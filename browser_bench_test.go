package main

// Fixture and servers for the local browser benchmark,
// scripts/html-browser-bench.mjs (#46). Everything runs on loopback with
// generated certificates; nothing reaches the network. This file uses only
// APIs that main also has, so the same benchmark can run against main.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/ca"
)

const (
	benchHost   = "bench.test"
	benchAdHost = "ads.bench.test"
)

// benchVariants are the page paths under /page/. "staged" pages arrive in
// three parts, paced by the origin like a slow backend; the pacing is the
// fixture's subject, not a wait in the benchmark.
// revalidated pages are "no-cache" with an ETag; revalidated-nomatch is left
// unedited by filter-simple, so the browser keeps the origin's validator and
// its revalidation exercises the proxy's one-time refetch.
var benchVariants = []string{"fast-nomatch", "staged-nomatch", "staged-early", "staged-late", "cacheable", "revalidated", "revalidated-nomatch"}

type benchOrigin struct {
	stageDelay time.Duration
	hero, ad   []byte

	mu     sync.Mutex
	counts map[string]int // "host path cond|uncond" -> requests
}

func newBenchOrigin() *benchOrigin {
	return &benchOrigin{hero: benchPNG(1200, 500, color.RGBA{40, 90, 160, 255}), ad: benchPNG(300, 250, color.RGBA{200, 60, 60, 255}), counts: map[string]int{}}
}

func benchPNG(w, h int, c color.RGBA) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{c.R, uint8(int(c.G) + y*60/h), uint8(int(c.B) + x*60/w), 255})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

// pageParts returns a variant's HTML in its three stages. All variants show
// the same visible content: a heading, a hero image and an article.
func (o *benchOrigin) pageParts(variant string) [3]string {
	head := `<!doctype html><html><head><meta charset="utf-8"><title>Bench article</title><link rel="stylesheet" href="/site.css">`
	if strings.Contains(variant, "early") {
		// Stripped by URL rules: the edit is certain at this tag.
		head += `<script src="https://` + benchAdHost + `/ad.js"></script>`
	}
	head += `</head><body><h1 class="hero-title">A local benchmark article</h1><img class="hero" src="/hero.png" width="1200" height="500" alt="">`
	var article strings.Builder
	for i := range 40 {
		fmt.Fprintf(&article, `<p class="article">Paragraph %d. Ordinary article text with <a href="/page/%d">links</a>, <span class="meta-%d">markup</span> and enough words to fill a line or two on a normal screen.</p>`, i, i, i)
	}
	text := article.String()
	half := strings.Index(text[len(text)/2:], "<p") + len(text)/2
	// A blocked embed that the HTML filter does not edit: only the request
	// is blocked (an <img>, not a strippable script or frame).
	middle := text[half:] + `<div class="sidebar"><img src="https://` + benchAdHost + `/banner.png" width="300" height="250" alt=""></div>`
	tail := `</body></html>`
	if strings.Contains(variant, "late") || variant == "cacheable" || variant == "revalidated" {
		// A simple selector that matches only near the end.
		tail = `<div class="ad-late">Sponsored</div>` + tail
	}
	return [3]string{head + text[:half], middle, tail}
}

func (o *benchOrigin) page(variant string) string {
	p := o.pageParts(variant)
	return p[0] + p[1] + p[2]
}

func (o *benchOrigin) count(r *http.Request) {
	cond := "uncond"
	if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
		cond = "cond"
	}
	o.mu.Lock()
	o.counts[r.Host+" "+r.URL.Path+" "+cond]++
	o.mu.Unlock()
}

func (o *benchOrigin) takeCounts() map[string]int {
	o.mu.Lock()
	defer o.mu.Unlock()
	c := o.counts
	o.counts = map[string]int{}
	return c
}

func (o *benchOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.count(r)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	h := w.Header()
	if host == benchAdHost {
		h.Set("Cache-Control", "max-age=600")
		switch r.URL.Path {
		case "/ad.js":
			h.Set("Content-Type", "text/javascript")
			w.Write([]byte(`window.adLoaded = true;`))
		case "/banner.png":
			h.Set("Content-Type", "image/png")
			w.Write(o.ad)
		default:
			http.NotFound(w, r)
		}
		return
	}
	switch {
	case r.URL.Path == "/site.css":
		h.Set("Content-Type", "text/css")
		h.Set("Cache-Control", "max-age=600")
		w.Write([]byte(`body{font:16px/1.5 sans-serif;margin:2em auto;max-width:60em}.hero{display:block;width:100%;height:auto}.sidebar{float:right;margin:0 0 1em 1em}`))
	case r.URL.Path == "/hero.png":
		h.Set("Content-Type", "image/png")
		h.Set("Cache-Control", "max-age=600")
		w.Write(o.hero)
	case strings.HasPrefix(r.URL.Path, "/page/"):
		o.servePage(w, r, strings.TrimPrefix(r.URL.Path, "/page/"))
	default:
		http.NotFound(w, r)
	}
}

func (o *benchOrigin) servePage(w http.ResponseWriter, r *http.Request, variant string) {
	h := w.Header()
	etag := `"` + variant + `-v1"`
	h.Set("ETag", etag)
	switch variant {
	case "cacheable":
		h.Set("Cache-Control", "max-age=600")
	case "revalidated", "revalidated-nomatch":
		h.Set("Cache-Control", "no-cache")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	default:
		h.Set("Cache-Control", "no-store")
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Vary", "Accept-Encoding")
	parts := o.pageParts(variant)
	var out interface {
		Write([]byte) (int, error)
	} = w
	var zw *gzip.Writer
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		zw = gzip.NewWriter(w)
		out = zw
	}
	for i, part := range parts {
		out.Write([]byte(part))
		if i < len(parts)-1 && strings.HasPrefix(variant, "staged") {
			if zw != nil {
				zw.Flush()
			}
			w.(http.Flusher).Flush()
			select {
			case <-time.After(o.stageDelay):
			case <-r.Context().Done():
				return
			}
		}
	}
	if zw != nil {
		zw.Close()
	}
}

// benchRules are the rule profiles. filter-simple has the URL rules and
// simple class/id selectors that select the no-match, early and late paths;
// filter-list adds complex generic selectors, as real lists have, which make
// every page's edit certain at its start. Filler rules are synthetic and
// never match; their count is chosen to be in the order of a large list.
func benchRules(profile string) *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	if profile == "empty" {
		return rs
	}
	rs.AddLine("||" + benchAdHost + "^")
	rs.AddLine("##.ad-late")
	for i := range 20000 {
		rs.AddLine(fmt.Sprintf("||tracker%05d.example^", i))
	}
	for i := range 5000 {
		rs.AddLine(fmt.Sprintf("##.promo-%05d", i))
		rs.AddLine(fmt.Sprintf("###sponsor-%05d", i))
	}
	if profile == "filter-list" {
		for i := range 300 {
			rs.AddLine(fmt.Sprintf(`##div[id^="gpt-slot-%d"]`, i))
		}
	}
	return rs
}

// benchConfig tells the benchmark script where everything listens.
type benchConfig struct {
	Origin  string            `json:"origin"`
	Proxies map[string]string `json:"proxies"`
	Control string            `json:"control"`
	SPKI    []string          `json:"spki"`
}

// TestBrowserBenchServer serves the benchmark until the script asks it to
// stop. It does nothing unless BENCH_CONFIG names a file for its addresses.
func TestBrowserBenchServer(t *testing.T) {
	path := os.Getenv("BENCH_CONFIG")
	if path == "" {
		t.Skip("run by scripts/html-browser-bench.mjs")
	}
	caCert, caKey, err := ca.Generate()
	if err != nil {
		t.Fatal(err)
	}
	certs := ca.NewCache(caCert, caKey)
	cfg := benchConfig{Proxies: map[string]string{}}
	// Direct and proxied connections present the same leaf certificates,
	// which the browser trusts by SPKI so that it caches normally.
	for _, host := range []string{benchHost, benchAdHost} {
		leaf, err := certs.GetCert(host)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(leaf.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
		cfg.SPKI = append(cfg.SPKI, base64.StdEncoding.EncodeToString(sum[:]))
	}

	origin := newBenchOrigin()
	origin.stageDelay = 150 * time.Millisecond
	if v, err := strconv.Atoi(os.Getenv("BENCH_STAGE_MS")); err == nil {
		origin.stageDelay = time.Duration(v) * time.Millisecond
	}
	upstream := httptest.NewUnstartedServer(origin)
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return certs.GetCert(hello.ServerName)
	}}
	upstream.StartTLS()
	defer upstream.Close()
	cfg.Origin = upstream.Listener.Addr().String()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, profile := range []string{"empty", "filter-simple", "filter-list"} {
		p := newProxyHandler(certs, ca.EncodeCertPEM(caCert))
		p.baselineRules.Store(benchRules(profile))
		p.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
		p.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, cfg.Origin)
		}
		server := httptest.NewServer(p)
		defer server.Close()
		cfg.Proxies[profile] = server.Listener.Addr().String()
	}

	quit := make(chan struct{})
	var once sync.Once
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/counts":
			json.NewEncoder(w).Encode(origin.takeCounts())
		case "/quit":
			once.Do(func() { close(quit) })
		}
	}))
	defer control.Close()
	cfg.Control = control.URL

	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-quit:
	case <-time.After(60 * time.Minute):
		t.Fatal("benchmark did not finish")
	}
}
