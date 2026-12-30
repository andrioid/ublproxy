package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The browser benchmark (scripts/html-browser-bench.mjs) is only meaningful
// if its fixture behaves as described: every mode shows the same visible
// content, and each page variant takes the filter path it is named after.
// This checks that in-process, without a browser.
func TestBrowserBenchFixture(t *testing.T) {
	visible := func(t *testing.T, body string) string {
		t.Helper()
		h1 := regexp.MustCompile(`<h1 class="hero-title">([^<]+)</h1>`).FindStringSubmatch(body)
		if h1 == nil || !strings.Contains(body, `<img class="hero" src="/hero.png"`) {
			t.Fatalf("visible core missing: %.300s", body)
		}
		return h1[1] + "|" + strings.Repeat("p", strings.Count(body, `<p class="article">`))
	}
	fetch := func(t *testing.T, env *interceptedEnv, path string, edit func(*http.Request)) exchange {
		t.Helper()
		req := browserRequest(t, benchHost, path)
		req.Header.Set("Accept-Encoding", "gzip")
		if edit != nil {
			edit(req)
		}
		ex := roundTrip(t, dialProxyHost(t, env, benchHost, true), req)
		if ex.err != nil {
			t.Fatal(ex.err)
		}
		if ex.resp.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(strings.NewReader(string(ex.body)))
			if err != nil {
				t.Fatal(err)
			}
			ex.body, _ = io.ReadAll(zr)
		}
		return ex
	}
	origin := newBenchOrigin()
	for _, variant := range benchVariants {
		t.Run(variant, func(t *testing.T) {
			t.Parallel()
			bodies := map[string]string{}
			for _, profile := range []string{"empty", "filter-simple", "filter-list"} {
				env := startInterceptedEnv(t, "connect", true, origin, benchRules(profile))
				bodies[profile] = string(fetch(t, env, "/page/"+variant, nil).body)
			}
			direct := origin.page(variant)
			for profile, body := range bodies {
				if visible(t, body) != visible(t, direct) {
					t.Errorf("%s: visible content differs from direct", profile)
				}
			}
			if bodies["empty"] != direct {
				t.Error("empty lists changed the page")
			}
			edited := bodies["filter-simple"] != direct
			wantEdited := !strings.HasSuffix(variant, "nomatch")
			if edited != wantEdited {
				t.Errorf("filter-simple edited=%t, want %t", edited, wantEdited)
			}
			if bodies["filter-list"] == direct {
				t.Error("filter-list left the page unedited; its complex selectors should commit every page")
			}
			if strings.Contains(variant, "early") && strings.Contains(bodies["filter-simple"], benchAdHost+"/ad.js") {
				t.Error("blocked script was not stripped")
			}
			if strings.Contains(direct, "ad-late") != strings.Contains(bodies["filter-simple"], ".ad-late {") {
				t.Error("late match not hidden")
			}
		})
	}
	t.Run("revalidated", func(t *testing.T) {
		env := startInterceptedEnv(t, "connect", true, origin, benchRules("empty"))
		first := fetch(t, env, "/page/revalidated", nil)
		again := fetch(t, env, "/page/revalidated", func(r *http.Request) { r.Header.Set("If-None-Match", first.resp.Header.Get("ETag")) })
		if again.resp.StatusCode != http.StatusNotModified {
			t.Errorf("revalidation got %d", again.resp.StatusCode)
		}
	})
	t.Run("blocked embeds", func(t *testing.T) {
		if !strings.Contains(origin.page("staged-nomatch"), "https://"+benchAdHost+"/banner.png") {
			t.Error("no blocked embed on the no-match page")
		}
	})
}

// The documented profile sizes (CONTRIBUTING.md, Browser benchmark) are
// the ones benchRules builds.
func TestBrowserBenchProfileSizes(t *testing.T) {
	for profile, want := range map[string][2]int{"filter-simple": {20001, 10001}, "filter-list": {20001, 10301}} {
		rs := benchRules(profile)
		if got := [2]int{rs.HostCount(), len(rs.GenericElementHideSelectors())}; got != want {
			t.Errorf("%s: %d URL host rules and %d cosmetic selectors, documented %d and %d", profile, got[0], got[1], want[0], want[1])
		}
	}
}
