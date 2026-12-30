package main

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

// #51 A5: the browser fixtures (scripts/browser-fixtures.mjs) are only
// meaningful if each page went through the production HTML filter and kept
// what the browser later checks. This checks those premises without a
// browser. Known limitations are not asserted either way, so a fix (A6)
// does not break this test.
func TestBrowserCompatFixtures(t *testing.T) {
	fixtures := compatFixtures(t)
	if len(fixtures) == 0 {
		t.Fatal("no fixtures")
	}
	seen := map[string]bool{}
	for _, fx := range fixtures {
		t.Run(fx.Name, func(t *testing.T) {
			if seen[fx.Name] {
				t.Fatalf("duplicate fixture name")
			}
			seen[fx.Name] = true
			if !strings.Contains(fx.Body, `<style`) {
				t.Errorf("no injected style: %.300s", fx.Body)
			}
			for _, p := range fx.Probes {
				if p.When == "initial" && !strings.Contains(fx.Body, p.Marker) {
					t.Errorf("initial probe %s is missing from the filtered page", p.Selector)
				}
				if p.When == "delayed" && strings.Contains(fx.Body, p.Marker) {
					t.Errorf("delayed probe %s is already in the HTML", p.Selector)
				}
				if p.Expect == "hidden" && p.When == "initial" && !hidesSelector(fx.Body, p.Selector) {
					t.Errorf("filter did not hide %s at load", p.Selector)
				}
				switch p.Expect {
				case "hidden", "visible", "limitation":
				default:
					t.Errorf("probe %s: unknown expectation %q", p.Selector, p.Expect)
				}
				if p.Expect == "limitation" && p.Note == "" {
					t.Errorf("limitation probe %s has no note", p.Selector)
				}
			}
			for _, c := range append(append([]compatControl{}, fx.Controls...), fx.LimitedControls...) {
				if !strings.Contains(fx.Body, `id="`+c.ID+`"`) {
					t.Errorf("control %s is missing from the filtered page", c.ID)
				}
			}
			for _, id := range fx.TabOrder {
				if !strings.Contains(fx.Body, `id="`+id+`"`) {
					t.Errorf("tab stop %s is missing from the filtered page", id)
				}
			}
			if fx.Delayed && !strings.Contains(fx.Body, `data-delayed`) {
				t.Error("the site's delayed-content script was not kept")
			}
			switch fx.Scroll {
			case "", "scrolls", "limitation":
			default:
				t.Errorf("unknown scroll expectation %q", fx.Scroll)
			}
		})
	}
	// The fixtures cover each area A5 names, in both expectations.
	var initial, delayed, limitation, scroll, focus, controls bool
	for _, fx := range fixtures {
		for _, p := range fx.Probes {
			initial = initial || p.When == "initial" && p.Expect == "hidden"
			delayed = delayed || p.When == "delayed" && p.Expect == "hidden"
			limitation = limitation || p.Expect == "limitation"
		}
		scroll = scroll || fx.Scroll == "scrolls"
		focus = focus || len(fx.TabOrder) > 0
		controls = controls || len(fx.Controls) > 0
	}
	if !initial || !delayed || !limitation || !scroll || !focus || !controls {
		t.Errorf("coverage: initial=%t delayed=%t limitation=%t scroll=%t focus=%t controls=%t", initial, delayed, limitation, scroll, focus, controls)
	}
}

// TestBrowserCompatFixtureFile writes the fixtures for
// scripts/browser-fixtures.mjs; it does nothing unless the script runs it.
func TestBrowserCompatFixtureFile(t *testing.T) {
	path := os.Getenv("BROWSER_COMPAT_FIXTURES")
	if path == "" {
		t.Skip("run by scripts/browser-fixtures.mjs")
	}
	data, err := json.MarshalIndent(compatFixtures(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// hidesSelector reports whether the injected CSS names sel.
func hidesSelector(body, sel string) bool {
	return strings.Contains(body, sel+" {") || strings.Contains(body, sel+",")
}

// compatProbe is one element the browser checks after load (When
// "initial") or after the site's own script inserted it (When "delayed").
// Expect "limitation" is a known gap: the browser reports what it sees as a
// diagnostic and never fails on it.
type compatProbe struct {
	Selector string `json:"selector"`
	Marker   string `json:"-"` // its literal class="x" or id="x" markup
	When     string `json:"when"`
	Expect   string `json:"expect"` // hidden, visible or limitation
	Note     string `json:"note,omitempty"`
}

// compatControl is a site control that must stay visible, reachable and
// working: a button counts activations, an input accepts typing.
type compatControl struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // button or input
	Note string `json:"note,omitempty"`
}

type compatFixture struct {
	Name  string   `json:"name"`
	Rules []string `json:"rules"`
	Body  string   `json:"body"` // after the production HTML filter
	// Delayed: the page inserts content in its load handler and then sets
	// data-delayed="done" on <html>, the runner's single signal.
	Delayed bool          `json:"delayed"`
	Probes  []compatProbe `json:"probes"`
	// Controls must work after load and after any delayed content.
	Controls []compatControl `json:"controls"`
	// LimitedControls are known to be covered by delayed content; their
	// hit testing is reported, not asserted.
	LimitedControls []compatControl `json:"limitedControls"`
	// TabOrder is the ids that Tab must reach from the top, in order,
	// skipping everything hidden.
	TabOrder []string `json:"tabOrder"`
	// Scroll: "scrolls" must move on wheel and touch; "limitation" is
	// reported only.
	Scroll     string `json:"scroll,omitempty"`
	ScrollNote string `json:"scrollNote,omitempty"`
}

// compatSiteScript is the site's own code: control handlers and, in its
// load handler, the insertion of later markup (target id -> HTML), as a site
// adds a popup. The markup is a JSON string inside the script, so the
// filter's tokenizer never sees those elements.
func compatSiteScript(later map[string]string) string {
	if later == nil {
		later = map[string]string{}
	}
	data, _ := json.Marshal(later) // escapes <, > and &
	return `<script>
document.addEventListener('click', e => { const b = e.target.closest('button'); if (b) b.dataset.clicks = String(Number(b.dataset.clicks || 0) + 1); });
addEventListener('load', () => {
  for (const [id, html] of Object.entries(` + string(data) + `)) document.getElementById(id).insertAdjacentHTML('beforeend', html);
  document.documentElement.setAttribute('data-delayed', 'done');
});
</script>`
}

func compatPage(head, body string, later map[string]string) string {
	return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fixture</title><style>body{font:16px/1.5 sans-serif;margin:0 auto;max-width:60em;padding:0 1em}button,input,a{font-size:18px;min-height:44px;margin:4px}` + head + `</style>` + compatSiteScript(later) + `</head><body>` + body + `</body></html>`
}

// compatChrome is page furniture shared by the fixtures: a navigation
// link, a search field, a hidden ad with focusable content and an article.
const compatChrome = `<nav><a id="home" href="#top">Home</a><input id="search" type="search" aria-label="Search"></nav>` +
	`<div class="ad-banner"><a id="ad-link" href="#ad">Sponsored</a><button id="ad-button">Buy</button></div>`

func compatFixtures(t *testing.T) []compatFixture {
	t.Helper()
	article := `<p class="article">Ordinary article text that stays visible.</p>`
	defs := []compatFixture{
		{
			Name:  "initial",
			Rules: []string{"##.ad-banner", "example.com##.promo-box", "##.overlay-ad"},
			Body: compatPage(`main{min-height:3000px}.overlay-ad{position:fixed;inset:0;background:#c33;z-index:10}`, compatChrome+
				`<main id="main">`+article+`<div class="promo-box"><button id="promo-button">Offer</button></div><button id="read-more">Read more</button></main>`+
				`<div class="overlay-ad">Full-page ad</div>`, nil),
			Probes: []compatProbe{
				{Selector: ".ad-banner", When: "initial", Expect: "hidden"},
				{Selector: ".promo-box", When: "initial", Expect: "hidden"},
				{Selector: ".overlay-ad", When: "initial", Expect: "hidden"},
				{Selector: ".article", When: "initial", Expect: "visible"},
			},
			Controls: []compatControl{{ID: "search", Kind: "input"}, {ID: "read-more", Kind: "button", Note: "under a hidden full-page overlay"}},
			TabOrder: []string{"home", "search", "read-more"},
			Scroll:   "scrolls",
		},
		{
			Name:    "delayed",
			Rules:   []string{"##.ad-banner", "##.late-popup", "example.com##.late-promo", "##.late-overlay"},
			Delayed: true,
			Body: compatPage(`#late-box{position:relative}.late-overlay{position:absolute;inset:0;background:#c33}`, compatChrome+
				`<main id="main">`+article+`<button id="read-more">Read more</button><div id="late-box"><button id="late-button">Continue</button></div></main>`, map[string]string{
				"main": `<div class="ad-banner" id="late-seen">Delayed ad, selector also at load</div><p class="late-article">Delayed site content</p>` +
					`<div class="late-popup">Delayed generic popup</div><div class="late-promo">Delayed site-specific promo</div>`,
				"late-box": `<div class="late-overlay">Delayed overlay</div>`,
			}),
			Probes: []compatProbe{
				{Selector: ".ad-banner", When: "initial", Expect: "hidden"},
				{Selector: "#late-seen", When: "delayed", Expect: "hidden"},
				{Selector: ".late-article", When: "delayed", Expect: "visible"},
				{Selector: ".late-popup", When: "delayed", Expect: "limitation", Note: "generic selector absent at load; delayed hiding is #51 A6"},
				{Selector: ".late-promo", When: "delayed", Expect: "limitation", Note: "site-specific selector absent at load; delayed hiding is #51 A6"},
				{Selector: ".late-overlay", When: "delayed", Expect: "limitation", Note: "delayed overlay over a control; delayed hiding is #51 A6"},
			},
			Controls:        []compatControl{{ID: "search", Kind: "input"}, {ID: "read-more", Kind: "button"}},
			LimitedControls: []compatControl{{ID: "late-button", Kind: "button", Note: "covered by the delayed overlay until delayed hiding exists"}},
			TabOrder:        []string{"home", "search", "read-more", "late-button"},
		},
		{
			Name:  "scroll-lock",
			Rules: []string{"##.ad-banner", "##.cookie-wall"},
			Body: compatPage(`main{min-height:3000px}body{overflow:hidden}.cookie-wall{position:fixed;inset:0;background:#333;color:#fff}`, compatChrome+
				`<main id="main">`+article+`<button id="read-more">Read more</button></main><div class="cookie-wall"><button id="accept">Accept</button></div>`, nil),
			Probes:     []compatProbe{{Selector: ".cookie-wall", When: "initial", Expect: "hidden"}, {Selector: ".article", When: "initial", Expect: "visible"}},
			Controls:   []compatControl{{ID: "read-more", Kind: "button"}},
			TabOrder:   []string{"home", "search", "read-more"},
			Scroll:     "limitation",
			ScrollNote: "hiding a cookie wall leaves the site's body{overflow:hidden} scroll lock",
		},
	}
	for i := range defs {
		fx := &defs[i]
		for j := range fx.Probes {
			p := &fx.Probes[j]
			p.Marker = `class="` + strings.TrimPrefix(p.Selector, ".") + `"`
			if strings.HasPrefix(p.Selector, "#") {
				p.Marker = `id="` + strings.TrimPrefix(p.Selector, "#") + `"`
			}
		}
		_, fx.Body = filterPage(t, streamRules(fx.Rules...), http.Header{}, fx.Body)
	}
	return defs
}
