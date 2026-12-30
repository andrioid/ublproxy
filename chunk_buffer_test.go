package main

import (
	"bytes"
	"io"
	"math/rand/v2"
	"testing"
)

// chunkBuffer must behave like one contiguous buffer: replay, ranges and
// edited output across chunk boundaries (#46).
func TestChunkBuffer(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var want bytes.Buffer
	var b chunkBuffer
	for want.Len() < 1<<20 {
		p := make([]byte, rng.IntN(9000))
		for i := range p {
			p[i] = byte('a' + rng.IntN(26))
		}
		if rng.IntN(2) == 0 {
			b.Write(p)
		} else {
			b.WriteString(string(p))
		}
		want.Write(p)
	}
	if b.Len() != want.Len() {
		t.Fatalf("Len %d, want %d", b.Len(), want.Len())
	}
	got, _ := io.ReadAll(b.Reader())
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatal("replay differs")
	}
	for _, r := range [][2]int{{0, 0}, {0, 10}, {4090, 4100}, {12280, 12300}, {want.Len() - 5, want.Len()}} {
		if got := b.Range(r[0], r[1]); !bytes.Equal(got, want.Bytes()[r[0]:r[1]]) {
			t.Errorf("Range%v differs", r)
		}
	}
	edits := []bufferEdit{{0, 0, "<head>"}, {4095, 4097, "XY-Z"}, {12287, 12287, "ins"}, {want.Len() - 1, want.Len(), "end"}}
	var expect bytes.Buffer
	pos := 0
	for _, e := range edits {
		expect.Write(want.Bytes()[pos:e.start])
		expect.WriteString(e.text)
		pos = e.end
	}
	expect.Write(want.Bytes()[pos:])
	var out bytes.Buffer
	if err := b.WriteEdited(&out, edits); err != nil || !bytes.Equal(out.Bytes(), expect.Bytes()) {
		t.Fatalf("edited output differs (err %v)", err)
	}
	b.Reset()
	if b.Len() != 0 {
		t.Fatal("Reset left data")
	}
	kept := 0
	for _, c := range b.chunks {
		kept += cap(c)
	}
	if kept > keepChunks {
		t.Errorf("Reset kept %d bytes", kept)
	}
	b.WriteString("again")
	if got, _ := io.ReadAll(b.Reader()); string(got) != "again" {
		t.Errorf("after Reset: %q", got)
	}
}

// Streaming reuses the chunks Reset keeps instead of allocating new ones.
func TestChunkBufferReuseAfterReset(t *testing.T) {
	var b chunkBuffer
	p := bytes.Repeat([]byte("x"), 1000)
	cycle := func() {
		for b.Len() < drainSize {
			b.Write(p)
		}
		b.Reset()
	}
	cycle()
	if allocs := testing.AllocsPerRun(20, cycle); allocs != 0 {
		t.Errorf("%.0f allocations per flush cycle after warm-up", allocs)
	}
}
