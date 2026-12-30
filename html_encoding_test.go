package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"ublproxy/internal/blocklist"
)

func encodedHTML(t *testing.T, encoding string, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "br":
		w = brotli.NewWriter(&b)
	case "zstd":
		var err error
		w, err = zstd.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
	default:
		return body
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func encodingProxy() *proxyHandler {
	p := newProxyHandler(nil, nil)
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad")
	p.baselineRules.Store(rs)
	return p
}

type interruptedBody struct {
	io.Reader
	failed bool
	closed bool
}

func (b *interruptedBody) Read(p []byte) (int, error) {
	if !b.failed {
		b.failed = true
		n, _ := b.Reader.Read(p[:min(len(p), 5)])
		return n, errors.New("temporary read failure")
	}
	return b.Reader.Read(p)
}
func (b *interruptedBody) Close() error { b.closed = true; return nil }

// INT-01, INT-02: even decoder read-ahead and partial upstream reads must be replayed.
func TestHTMLFailureReplaysOriginal(t *testing.T) {
	for _, encoding := range []string{"gzip", "br", "zstd", "", "gzip, br", "x-gzip-like"} {
		for _, partial := range []bool{false, true} {
			t.Run(encoding+strconv.FormatBool(partial), func(t *testing.T) {
				wire := encodedHTML(t, encoding, []byte(`<html><body class="ad">keep me</body></html>`))
				if !partial && (encoding == "gzip" || encoding == "br" || encoding == "zstd") {
					wire = wire[:len(wire)-3]
				}
				if !partial && encoding == "" {
					return
				}
				source := &interruptedBody{Reader: bytes.NewReader(wire), failed: !partial || encoding == "gzip, br" || encoding == "x-gzip-like"}
				resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {encoding}, "Etag": {`"original"`}}, Body: source}
				headers := resp.Header.Clone()
				_, stats := encodingProxy().applyElementHiding(resp, "example.com", "")
				if stats.Modified {
					t.Fatal("failure must not modify response")
				}
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, wire) {
					t.Errorf("replayed %d bytes, want original %d", len(got), len(wire))
				}
				if !reflect.DeepEqual(resp.Header, headers) {
					t.Error("fallback changed headers")
				}
				resp.Body.Close()
				if !source.closed {
					t.Error("original body not closed")
				}
			})
		}
	}
}

// PERF-03, INT-02: preserve acceptable upstream coding, honor exclusions, and repair metadata.
func TestHTMLRecompression(t *testing.T) {
	cases := []struct{ original, accept, want string }{
		{"gzip", "gzip", "gzip"}, {"gzip", "gzip;q=0.1, br;q=1", "gzip"},
		{"gzip", "GZIP;Q=0, BR;q=1", "br"}, {"gzip", "gzip;q=NaN", ""},
		{"gzip", "gzip;q=1, gzip;q=0, br;q=1", "br"}, {"br", "br, gzip;q=1", "br"}, {"zstd", "zstd", "zstd"},
		{"gzip", "gzip;q=0, br;q=0.5", "br"},
		{"gzip", "gzip;q=0, br;q=0.5, identity;q=1", ""}, {"gzip", "gzip;q=0, zstd;q=1", "zstd"},
		{"gzip", "gzip;q=0", ""}, {"gzip", "EMPTY", ""}, {"br", "", "br"}, {"", "", ""}, {"", "identity", ""},
		{"gzip", "*;q=0, identity;q=1", ""}, {"gzip", "*;q=0.5", "gzip"},
		{"", "br;q=0.2, gzip;q=0.8", "gzip"}, {"", "gzip;q=0, *;q=1", "br"},
		{"gzip", "gzip;q=0, br;q=0, zstd;q=0, identity;q=0", "PASS"},
	}
	for _, tc := range cases {
		t.Run(tc.original+"/"+tc.accept, func(t *testing.T) {
			wire := encodedHTML(t, tc.original, []byte(`<html><head></head><body class="ad">content</body></html>`))
			req := httptest.NewRequest("GET", "http://example.com", nil)
			if tc.accept == "EMPTY" {
				req.Header.Set("Accept-Encoding", "")
			} else if tc.accept != "" {
				req.Header.Set("Accept-Encoding", tc.accept)
			}
			resp := &http.Response{Request: req, StatusCode: 200, ContentLength: int64(len(wire)), Header: http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {tc.original}, "Content-Length": {strconv.Itoa(len(wire))}, "Etag": {`"old"`}, "Last-Modified": {"yesterday"}, "Content-Md5": {"old"}, "Digest": {"old"}, "Vary": {"Origin"}}, Body: io.NopCloser(bytes.NewReader(wire))}
			result, stats := encodingProxy().applyElementHiding(resp, "example.com", "")
			if tc.want == "PASS" {
				if stats.Modified {
					t.Fatal("no acceptable representation must pass through")
				}
				got, _ := io.ReadAll(resp.Body)
				if !bytes.Equal(got, wire) {
					t.Fatal("lost original")
				}
				return
			}
			if !stats.Modified {
				t.Fatal("expected filtering")
			}
			if got := resp.Header.Get("Content-Encoding"); got != tc.want {
				t.Fatalf("coding=%q want %q", got, tc.want)
			}
			var reader io.Reader = bytes.NewReader(result)
			switch tc.want {
			case "gzip":
				r, err := gzip.NewReader(reader)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				reader = r
			case "br":
				reader = brotli.NewReader(reader)
			case "zstd":
				r, err := zstd.NewReader(reader)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				reader = r
			}
			decoded, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(decoded, []byte("display: none")) || !bytes.Contains(decoded, []byte("content")) {
				t.Fatal("invalid filtered HTML")
			}
			for _, key := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest"} {
				if resp.Header.Get(key) != "" {
					t.Errorf("stale %s", key)
				}
			}
			if resp.ContentLength != int64(len(result)) || resp.Header.Get("Content-Length") != strconv.Itoa(len(result)) {
				t.Error("incorrect length")
			}
			if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept-Encoding") || !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Origin") {
				t.Error("incorrect Vary")
			}
		})
	}
}

// INT-02: transport must preserve even the absence of Accept-Encoding.
func TestForwardEncodingPreferences(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		for _, accept := range []string{"", "EMPTY", "MULTI", "gzip;q=0, br;q=0.5"} {
			env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !reflect.DeepEqual(r.Header.Values("Accept-Encoding"), encodingValues(accept)) {
					t.Errorf("upstream encoding=%q want %q", r.Header.Values("Accept-Encoding"), encodingValues(accept))
				}
				w.Write([]byte("ok"))
			}), nil)
			client := env.httpClient(t)
			client.Transport.(*http.Transport).DisableCompression = true
			for _, target := range []string{env.httpURL, env.httpsURL} {
				req, _ := http.NewRequest("GET", target, nil)
				if values := encodingValues(accept); values != nil {
					req.Header["Accept-Encoding"] = values
				}
				if upgrade {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
	}
}

// INT-02: transparent HTTP, including upgrade fallbacks, shares forwarding semantics.
func TestTransparentForwardEncodingPreferences(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		for _, accept := range []string{"", "EMPTY", "MULTI", "gzip;q=0, br;q=0.5"} {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !reflect.DeepEqual(r.Header.Values("Accept-Encoding"), encodingValues(accept)) {
					t.Errorf("upstream encoding=%q want %q", r.Header.Values("Accept-Encoding"), encodingValues(accept))
				}
				w.Write([]byte("ok"))
			}))
			defer upstream.Close()
			env := startTransparentHTTPTestEnv(t)
			req, _ := http.NewRequest("GET", env.server.URL+"/test", nil)
			req.Host = strings.TrimPrefix(upstream.URL, "http://")
			if values := encodingValues(accept); values != nil {
				req.Header["Accept-Encoding"] = values
			}
			if upgrade {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}
			client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
			defer client.CloseIdleConnections()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
}

// INT-02, PERF-03: exercise the serialized response on each HTML forwarding path.
func TestHTMLRepresentationAcrossPaths(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		for _, encoding := range []string{"gzip", "br", "zstd"} {
			t.Run(encoding+strconv.FormatBool(corrupt), func(t *testing.T) {
				wire := encodedHTML(t, encoding, []byte(`<html><head></head><body class="ad">keep</body></html>`))
				if corrupt {
					wire = wire[:len(wire)-3]
				}
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					w.Header().Set("Content-Encoding", encoding)
					w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
					w.Header().Set("ETag", `"original"`)
					w.Header().Set("Vary", "Origin")
					w.Write(wire)
				})
				rs := blocklist.NewRuleSet()
				rs.AddLine("##.ad")
				env := startTestEnv(t, upstream, rs)
				trans := startTransparentHTTPTestEnv(t)
				trans.proxy.baselineRules.Store(rs)
				for _, path := range []string{"http", "connect", "transparent"} {
					target := env.httpURL
					if path == "connect" {
						target = env.httpsURL
					}
					if path == "transparent" {
						target = trans.server.URL
					}
					req, _ := http.NewRequest("GET", target, nil)
					req.Header.Set("Accept-Encoding", encoding)
					client := env.httpClient(t)
					client.Transport.(*http.Transport).DisableCompression = true
					if path == "transparent" {
						req.Host = strings.TrimPrefix(env.httpURL, "http://")
						client = &http.Client{Transport: &http.Transport{DisableCompression: true}}
					}
					defer client.CloseIdleConnections()
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					got, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil {
						// #46 streams edited pages. Corruption a decoder
						// only notices after an edit was committed aborts
						// the response; it never ends cleanly altered.
						if corrupt && resp.Header.Get("ETag") == "" {
							continue
						}
						t.Fatalf("%s read: %v", path, err)
					}
					// Edited pages stream with an unknown length (#46).
					if resp.ContentLength >= 0 && resp.ContentLength != int64(len(got)) {
						t.Errorf("%s length %d want %d", path, resp.ContentLength, len(got))
					}
					if resp.Header.Get("Content-Encoding") != encoding {
						t.Errorf("%s lost encoding", path)
					}
					if corrupt {
						if !bytes.Equal(got, wire) || resp.Header.Get("ETag") != `"original"` {
							t.Errorf("%s lost original response", path)
						}
					} else {
						if bytes.Equal(got, wire) || resp.Header.Get("ETag") != "" {
							t.Errorf("%s missing transformation", path)
						}
						if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept-Encoding") {
							t.Errorf("%s lost Vary", path)
						}
					}
				}
			})
		}
	}
}

// INT-02: preserve the entire response even when decoder initialization fails.
func TestHTMLInvalidEncodingHeaderReplay(t *testing.T) {
	for _, encoding := range []string{"gzip", "br", "zstd"} {
		wire := []byte(strings.Repeat("invalid compressed bytes ", 1000))
		resp := &http.Response{Header: http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(wire))}
		_, stats := encodingProxy().applyElementHiding(resp, "example.com", "")
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if stats.Modified || err != nil || !bytes.Equal(got, wire) {
			t.Errorf("%s initialization failure lost original", encoding)
		}
	}
}

func encodingValues(accept string) []string {
	switch accept {
	case "":
		return nil
	case "EMPTY":
		return []string{""}
	case "MULTI":
		return []string{"gzip;q=0", "br;q=0.5"}
	default:
		return []string{accept}
	}
}

// PERF-03: negotiation adds Vary without weakening existing cache variation.
func TestHTMLVaryPreserved(t *testing.T) {
	for _, vary := range []string{"Origin", "*", "origin, ACCEPT-ENCODING"} {
		resp := &http.Response{Header: http.Header{"Vary": {vary}}}
		setHTMLRepresentation(resp, []byte("body"), "")
		values := resp.Header.Values("Vary")
		if vary == "Origin" {
			if !reflect.DeepEqual(values, []string{"Origin", "Accept-Encoding"}) {
				t.Errorf("Vary=%v", values)
			}
		} else if !reflect.DeepEqual(values, []string{vary}) {
			t.Errorf("Vary=%v", values)
		}
	}
}

// INT-02: ranges describe upstream representation bytes and cannot be rewritten.
func TestHTMLRangesSkipBeforeReading(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		contentRange []string
	}{
		{"partial_status", http.StatusPartialContent, nil},
		{"range_header", http.StatusOK, []string{"bytes 0-9/100"}},
		{"empty_range_header", http.StatusOK, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.com", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			source := &unreadRangeBody{Reader: strings.NewReader("0123456789")}
			resp := &http.Response{Request: req, StatusCode: tc.status, ContentLength: 10, Header: http.Header{"Content-Type": {"text/html"}, "Content-Length": {"10"}, "Etag": {`"range"`}}, Body: source}
			if tc.contentRange != nil {
				resp.Header["Content-Range"] = tc.contentRange
			}
			headers := resp.Header.Clone()
			modified, stats := encodingProxy().applyElementHiding(resp, "example.com", "")
			if source.reads != 0 || source.closed {
				t.Errorf("range body consumed before passthrough: reads=%d closed=%v", source.reads, source.closed)
			}
			if modified != nil || stats.Modified || resp.ContentLength != 10 || !reflect.DeepEqual(resp.Header, headers) {
				t.Error("range response was modified")
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(got) != "0123456789" {
				t.Errorf("range body=%q err=%v", got, err)
			}
		})
	}
}

type unreadRangeBody struct {
	io.Reader
	reads  int
	closed bool
}

func (b *unreadRangeBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *unreadRangeBody) Close() error               { b.closed = true; return nil }

// INT-02: preserve the exact range representation on each forwarding path,
// even with gzip accepted and active filters that would otherwise transform it.
func TestHTMLRangesWirePassthrough(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		contentRange string
	}{
		{"partial_status", http.StatusPartialContent, ""},
		{"range_header", http.StatusOK, "bytes 0-9/100"},
		{"partial_with_range", http.StatusPartialContent, "bytes 0-9/100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := []byte("0123456789")
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept-Encoding") != "gzip" {
					t.Errorf("upstream encoding=%q", r.Header.Get("Accept-Encoding"))
				}
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Length", "10")
				w.Header().Set("ETag", `"range"`)
				w.Header().Set("Vary", "Origin")
				if tc.contentRange != "" {
					w.Header().Set("Content-Range", tc.contentRange)
				}
				w.WriteHeader(tc.status)
				w.Write(wire)
			})
			rs := blocklist.NewRuleSet()
			rs.AddLine("##.ad")
			env := startTestEnv(t, upstream, rs)
			trans := startTransparentHTTPTestEnv(t)
			trans.proxy.baselineRules.Store(rs)
			for _, path := range []string{"http", "connect", "transparent"} {
				t.Run(path, func(t *testing.T) {
					target := env.httpURL
					if path == "connect" {
						target = env.httpsURL
					}
					if path == "transparent" {
						target = trans.server.URL
					}
					req, _ := http.NewRequest("GET", target, nil)
					req.Header.Set("Accept-Encoding", "gzip")
					client := env.httpClient(t)
					client.Transport.(*http.Transport).DisableCompression = true
					if path == "transparent" {
						req.Host = strings.TrimPrefix(env.httpURL, "http://")
						client = &http.Client{Transport: &http.Transport{DisableCompression: true}}
					}
					defer client.CloseIdleConnections()
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					got, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, wire) {
						t.Errorf("wire body=%q, want %q", got, wire)
					}
					if resp.StatusCode != tc.status || resp.ContentLength != 10 || resp.Header.Get("Content-Length") != "10" || resp.Header.Get("Content-Range") != tc.contentRange {
						t.Errorf("changed range status/length: status=%d headers=%v", resp.StatusCode, resp.Header)
					}
					if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("ETag") != `"range"` || resp.Header.Get("Vary") != "Origin" {
						t.Errorf("changed representation headers: %v", resp.Header)
					}
				})
			}
		})
	}
}
