package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
)

// BRW-02, FLT-01, INT-04. The same browser journey must work with and
// without filtering. Count hits at the origin so a broken script can't
// masquerade as a successful block.
func TestBrowserSignIn(t *testing.T) {
	if os.Getenv("BROWSER_SIGN_IN") != "1" {
		t.Skip("requires Node and Chromium")
	}
	for _, mode := range []string{"direct", "proxy", "filtered"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			sites := signInSites(&hits)
			var address string
			if mode == "direct" {
				server := httptest.NewTLSServer(sites)
				t.Cleanup(server.Close)
				address = server.Listener.Addr().String()
			} else {
				rules := decisionRules()
				if mode == "filtered" {
					rules.AddLine("||tracker.test/visit.js")
				}
				address = startInterceptedEnv(t, "connect", true, sites, rules).address
			}
			cmd := exec.Command("node", "scripts/browser-signin.mjs", mode, address)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			want := int32(2)
			if mode == "filtered" {
				want = 0
			}
			if got := hits.Load(); got != want {
				t.Errorf("tracker origin received %d requests, want %d", got, want)
			}
		})
	}
}

func signInSites(hits *atomic.Int32) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET shop.test/{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><a href="/start">Sign in</a>`)
	})
	const state = "cart+42/return="
	cookie := func(w http.ResponseWriter, name, value string) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	has := func(r *http.Request, name, value string) bool {
		c, err := r.Cookie(name)
		return err == nil && c.Value == value
	}
	mux.HandleFunc("GET shop.test/start", func(w http.ResponseWriter, r *http.Request) {
		cookie(w, "state", state)
		http.Redirect(w, r, "https://identity.test/login?state="+url.QueryEscape(state), http.StatusFound)
	})
	mux.HandleFunc("GET identity.test/login", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state || r.Header.Get("Cookie") != "" {
			http.Error(w, "invalid sign-in request", 400)
			return
		}
		cookie(w, "challenge", "pending")
		fmt.Fprint(w, `<!doctype html><form method="post"><button name="account" value="alex">Continue as Alex</button></form>`)
	})
	mux.HandleFunc("POST identity.test/login", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("account") != "alex" || !has(r, "challenge", "pending") || r.URL.Query().Get("state") != state {
			http.Error(w, "missing challenge or state", 400)
			return
		}
		http.Redirect(w, r, "https://shop.test/return?code=demo&state="+url.QueryEscape(state), http.StatusSeeOther)
	})
	mux.HandleFunc("GET shop.test/return", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !has(r, "state", state) || q.Get("state") != state || q.Get("code") != "demo" || has(r, "challenge", "pending") {
			http.Error(w, "invalid callback", 400)
			return
		}
		cookie(w, "session", "alex")
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET shop.test/account", func(w http.ResponseWriter, r *http.Request) {
		if !has(r, "session", "alex") {
			http.Error(w, "missing session", 401)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `<!doctype html><h1>Welcome, Alex</h1><script src="https://tracker.test/visit.js"></script>`)
	})
	mux.HandleFunc("GET tracker.test/visit.js", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, "window.visitRecorded = true")
	})
	return mux
}
