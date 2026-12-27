package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

type replayBody struct {
	io.Reader
	io.Closer
}

// recordingReader also remembers errors delivered with bytes. Some decoders
// consume those bytes successfully without propagating the source read error.
type recordingReader struct {
	source   io.Reader
	consumed bytes.Buffer
	err      error
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.consumed.Write(p[:n])
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// readHTML preserves the wire bytes, including decoder read-ahead. If any
// later stage fails, callers can stream the original prefix and unread tail.
// Closing the replay body still closes the upstream connection's body.
func readHTML(resp *http.Response) (body []byte, err error) {
	original := resp.Body
	wire := &recordingReader{source: original}
	defer func() {
		if err == nil && wire.err != nil {
			body, err = nil, wire.err
		}
		resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(wire.consumed.Bytes()), original), Closer: original}
	}()
	switch strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))) {
	case "", "identity":
		return io.ReadAll(wire)
	case "gzip":
		r, err := gzip.NewReader(wire)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	case "br":
		return io.ReadAll(brotli.NewReader(wire))
	case "zstd":
		r, err := zstd.NewReader(wire)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(r)
	default:
		// Stacked or unknown codings must be forwarded exactly as received.
		return nil, fmt.Errorf("unsupported Content-Encoding")
	}
}

// outputEncoding prefers an acceptable original coding. Otherwise choose the
// highest quality supported compressor, then identity. RFC 9110 section 12.5.3
// distinguishes an absent header (all codings acceptable) from empty (identity).
func outputEncoding(resp *http.Response) (string, bool) {
	original := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if resp.Request == nil {
		return "", true
	}
	values, present := resp.Request.Header["Accept-Encoding"]
	if !present {
		if original == "gzip" || original == "br" || original == "zstd" {
			return original, true
		}
		return "", true
	}
	accept := strings.Join(values, ",")
	if strings.TrimSpace(accept) == "" {
		return "", true
	}
	qualities := make(map[string]float64)
	for _, part := range strings.Split(accept, ",") {
		fields := strings.Split(part, ";")
		coding := strings.ToLower(strings.TrimSpace(fields[0]))
		q := 1.0
		for _, param := range fields[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if strings.EqualFold(key, "q") {
				var err error
				q, err = strconv.ParseFloat(value, 64)
				if !ok || err != nil || !(q >= 0 && q <= 1) {
					q = 0
				}
			}
		}
		// Conflicting duplicates are treated conservatively, especially q=0.
		if old, ok := qualities[coding]; !ok || q < old {
			qualities[coding] = q
		}
	}
	quality := func(coding string) float64 {
		if q, ok := qualities[coding]; ok {
			return q
		}
		return qualities["*"]
	}
	if (original == "gzip" || original == "br" || original == "zstd") && quality(original) > 0 {
		return original, true
	}
	best := ""
	bestQ := 0.0
	for _, coding := range []string{"gzip", "br", "zstd"} {
		if q := quality(coding); q > bestQ {
			best, bestQ = coding, q
		}
	}
	// An explicitly preferred identity representation outranks alternatives.
	// Implicit identity remains a fallback so compression is still useful.
	if q, explicit := qualities["identity"]; explicit && q > bestQ {
		return "", true
	}
	if best != "" {
		return best, true
	}
	if q, ok := qualities["identity"]; ok {
		return "", q > 0
	}
	if q, ok := qualities["*"]; ok && q == 0 {
		return "", false
	}
	return "", true
}

// encodeHTML uses fast settings suitable for a router, with no new dependencies.
func encodeHTML(body []byte, encoding string) ([]byte, error) {
	if encoding == "" {
		return body, nil
	}
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch encoding {
	case "gzip":
		w, err = gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	case "br":
		w = brotli.NewWriterLevel(&buf, 1)
	case "zstd":
		w, err = zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	}
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(body); err != nil {
		w.Close()
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func setHTMLRepresentation(resp *http.Response, body []byte, encoding string) {
	resp.Header.Del("Content-Encoding")
	if encoding != "" {
		resp.Header.Set("Content-Encoding", encoding)
	}
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.TransferEncoding = nil
	// Upstream validators and digests describe the original representation.
	for _, key := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Accept-Ranges"} {
		resp.Header.Del(key)
		resp.Trailer.Del(key)
	}
	for _, value := range resp.Header.Values("Vary") {
		for _, token := range strings.Split(value, ",") {
			if strings.TrimSpace(token) == "*" || strings.EqualFold(strings.TrimSpace(token), "Accept-Encoding") {
				return
			}
		}
	}
	resp.Header.Add("Vary", "Accept-Encoding")
}
