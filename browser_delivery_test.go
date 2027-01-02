package main

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

// A signature-shaped URL must arrive unchanged. The unsigned control
// ensures that a disabled cleanup path cannot make this test pass.
func TestBrowserDownloads(t *testing.T) {
	browserModes(t, func(t *testing.T, mode string) {
		const clean = "file=one%20two&part=a%2Bb&part=c"
		const ordinary = clean + "&utm_source=shop"
		const signed = "X-Amz-Algorithm=AWS4-HMAC-SHA256&" + ordinary + "&X-Amz-Signature=example"
		sites := http.NewServeMux()
		sites.HandleFunc("GET shop.test/downloads", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<!doctype html><a href="/signed">Signed download</a><a href="/ordinary">Ordinary download</a>`)
		})
		for kind, query := range map[string]string{"signed": signed, "ordinary": ordinary} {
			sites.HandleFunc("GET shop.test/"+kind, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://files.test/"+kind+"?"+query, http.StatusFound)
			})
			sites.HandleFunc("GET files.test/"+kind, func(w http.ResponseWriter, r *http.Request) {
				want := query
				if mode == "filtered" && kind == "ordinary" {
					want = clean
				}
				if r.URL.RawQuery != want {
					t.Errorf("%s query = %q, want %q", kind, r.URL.RawQuery, want)
				}
				w.Header().Set("Content-Disposition", `attachment; filename="example.txt"`)
				w.Header().Set("Content-Type", "application/octet-stream")
				fmt.Fprintln(w, kind+" download")
			})
		}
		runBrowserJourney(t, "downloads", mode, sites, []string{"shop.test", "files.test"}, "||files.test^$removeparam=utm_source")
	})
}

func TestBrowserMedia(t *testing.T) {
	browserModes(t, func(t *testing.T, mode string) {
		var hits, titles atomic.Int32
		sites := http.NewServeMux()
		sites.HandleFunc("GET shop.test/watch", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<!doctype html><iframe name="player" src="https://media.test/player"></iframe>`)
		})
		sites.HandleFunc("GET media.test/player", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<!doctype html><video muted playsinline src="/clip.webm"></video>
<button>Play clip</button><output></output>
<script>
const video = document.querySelector('video');
document.querySelector('button').onclick = () => video.play();
video.onended = () => document.querySelector('output').value = 'Playback complete';
</script>
<script src="https://tracker.test/visit.js"></script>`)
		})
		sites.HandleFunc("GET tracker.test/visit.js", func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "window.visitRecorded = true")
		})
		sites.HandleFunc("GET media.test/clip.webm", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"clip"`)
			w.Header().Set("Content-Type", "video/webm")
			http.ServeFile(w, r, "testdata/clip.webm")
		})
		sites.HandleFunc("GET media.test/title", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "private, no-cache")
			w.Header().Set("ETag", `"v1"`)
			n := titles.Add(1)
			if n > 1 && r.Header.Get("If-None-Match") != `"v1"` {
				t.Errorf("request %d lost title validator", n)
			}
			switch n {
			case 1:
				fmt.Fprint(w, "First edition")
			case 2:
				w.WriteHeader(http.StatusNotModified)
			default:
				w.Header().Set("ETag", `"v2"`)
				fmt.Fprint(w, "Updated edition")
			}
		})
		runBrowserJourney(t, "media", mode, sites, []string{"shop.test", "media.test", "tracker.test"}, "||tracker.test/visit.js")
		if n := titles.Load(); n != 3 {
			t.Errorf("title requests = %d, want 3", n)
		}
		want := int32(1)
		if mode == "filtered" {
			want = 0
		}
		if n := hits.Load(); n != want {
			t.Errorf("tracker requests = %d, want %d", n, want)
		}
	})
}
