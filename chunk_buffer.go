package main

import (
	"bytes"
	"io"
)

// chunkBuffer holds bytes in chunks that are never moved, so growing it
// costs one allocation per chunk and no copies. A contiguous buffer instead
// copies everything held at each growth step, several times the page for a
// held document (#46 memory decision). Chunks double from 4 KiB to 256 KiB,
// so a small page stays small and at most one chunk is unused.
type chunkBuffer struct {
	chunks [][]byte
	cur    int // the chunk being filled; later chunks are empty
	n      int
}

const (
	minChunk = 4 << 10
	maxChunk = 256 << 10
	// keepChunks is what Reset keeps for the next flush: a streaming page
	// reuses its buffer, a long held page does not keep its hold.
	keepChunks = 64 << 10
)

func (b *chunkBuffer) Len() int { return b.n }

func (b *chunkBuffer) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		rest = rest[b.fill(rest, ""):]
	}
	return len(p), nil
}

func (b *chunkBuffer) WriteString(s string) (int, error) {
	for rest := s; len(rest) > 0; {
		rest = rest[b.fill(nil, rest):]
	}
	return len(s), nil
}

// fill copies the start of p or s into free space and reports how much.
func (b *chunkBuffer) fill(p []byte, s string) int {
	for b.cur < len(b.chunks) && len(b.chunks[b.cur]) == cap(b.chunks[b.cur]) {
		b.cur++
	}
	if b.cur == len(b.chunks) {
		size := minChunk
		if b.cur > 0 {
			size = min(2*cap(b.chunks[b.cur-1]), maxChunk)
		}
		b.chunks = append(b.chunks, make([]byte, 0, size))
	}
	last := b.cur
	c := b.chunks[last]
	var k int
	if p != nil {
		k = copy(c[len(c):cap(c)], p)
	} else {
		k = copy(c[len(c):cap(c)], s)
	}
	b.chunks[last] = c[:len(c)+k]
	b.n += k
	return k
}

// Reset empties the buffer, keeping up to keepChunks of capacity.
func (b *chunkBuffer) Reset() {
	kept, size := 0, 0
	for kept < len(b.chunks) && size+cap(b.chunks[kept]) <= keepChunks {
		size += cap(b.chunks[kept])
		b.chunks[kept] = b.chunks[kept][:0]
		kept++
	}
	clear(b.chunks[kept:])
	b.chunks = b.chunks[:kept]
	b.cur, b.n = 0, 0
}

// Release drops all chunks.
func (b *chunkBuffer) Release() { *b = chunkBuffer{} }

// Reader replays the buffer without copying it.
func (b *chunkBuffer) Reader() io.Reader {
	readers := make([]io.Reader, 0, len(b.chunks))
	for _, c := range b.chunks {
		if len(c) > 0 {
			readers = append(readers, bytes.NewReader(c))
		}
	}
	return io.MultiReader(readers...)
}

// Range returns a copy of b[start:end], for small spans such as one tag.
func (b *chunkBuffer) Range(start, end int) []byte {
	out := make([]byte, 0, end-start)
	b.each(start, end, func(p []byte) error { out = append(out, p...); return nil })
	return out
}

// bufferEdit replaces held bytes [start, end) with text when written out.
type bufferEdit struct {
	start, end int
	text       string
}

// WriteEdited writes the buffer to w with edits applied. Edits must be sorted
// and must not overlap; the buffer itself is not changed.
func (b *chunkBuffer) WriteEdited(w io.Writer, edits []bufferEdit) error {
	pos := 0
	write := func(p []byte) error { _, err := w.Write(p); return err }
	for _, e := range edits {
		if err := b.each(pos, e.start, write); err != nil {
			return err
		}
		if _, err := io.WriteString(w, e.text); err != nil {
			return err
		}
		pos = e.end
	}
	return b.each(pos, b.n, write)
}

// each calls fn with the stored bytes in [start, end), chunk by chunk.
func (b *chunkBuffer) each(start, end int, fn func([]byte) error) error {
	offset := 0
	for _, c := range b.chunks {
		lo, hi := max(start-offset, 0), min(end-offset, len(c))
		if lo < hi {
			if err := fn(c[lo:hi]); err != nil {
				return err
			}
		}
		offset += len(c)
		if offset >= end {
			break
		}
	}
	return nil
}
