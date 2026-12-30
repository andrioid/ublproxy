package blocklist

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// See FILTER_COMPATIBILITY.md for how these inputs are versioned and refreshed.
var updateCompat = flag.Bool("update-compat", false, "rewrite compatibility golden files and the snapshot manifest")

const compatDir = "testdata/compat"

func TestClassifyEntry(t *testing.T) {
	tests := []struct {
		line   string
		status entryStatus
		kind   string
	}{
		{"", entryIgnored, "blank"},
		{"! comment", entryIgnored, "comment"},
		{"# hosts comment", entryIgnored, "comment"},
		{"[Adblock Plus 2.0]", entryIgnored, "header"},
		{"!#include easylist-extra.txt", entryUnsupported, "include"},
		{"::1 localhost", entryIgnored, "hosts-local"},
		{"127.0.0.1 localhost", entryIgnored, "hosts-local"},
		{"0.0.0.0 0.0.0.0", entryIgnored, "hosts-local"},
		{"0.0.0.0 ads.example", entryAccepted, "hostname"},
		{"0.0.0.0 bad host.example", entryMalformed, "hosts"},
		{"||ads.example^", entryAccepted, "hostname"},
		{"||ads.example^$third-party", entryAccepted, "network"},
		{"/banner/*.gif", entryAccepted, "network"},
		{"@@||cdn.example^$script", entryAccepted, "network-exception"},
		{"@@||cdn.example^$inline-script", entryAccepted, "network-exception-broadened"},
		{"||ads.example^$badfilter", entryAccepted, "badfilter"},
		{"*$removeparam=utm_source", entryAccepted, "removeparam"},
		{"||example.com^$csp=script-src 'none'", entryAccepted, "csp"},
		{"||example.com^$permissions=geolocation=()", entryAccepted, "permissions"},
		{"||example.com^$header=via:1.1 ads", entryAccepted, "header"},
		{"||ads.example/a.js$script,redirect=noopjs", entryAccepted, "redirect"},
		{"||ads.example^$popup", entryUnsupported, "popup"},
		{"||ads.example^$replace=/a/b/", entryUnsupported, "option"},
		{"/a[/", entryMalformed, "network"},
		{"$third-party", entryUnsupported, "options-only"},
		{"@@||shop.example^$removeparam=ref", entryUnsupported, "removeparam-exception-broadened"},
		{"@@||shop.example^$removeparam", entryUnsupported, "removeparam-exception-broadened"},
		{"#@#+js(nostif, x)", entryUnsupported, "generic-scriptlet-exception"},
		{"$removeparam=fbclid", entryUnsupported, "options-only"},
		{"@@$generichide", entryUnsupported, "options-only"},
		{"##.ad", entryAccepted, "element-hiding"},
		{"example.com#@#.ad", entryAccepted, "element-hiding-exception"},
		{"example.com##.ad:has-text(Sponsored)", entryUnsupported, "procedural-cosmetic"},
		{"example.com##body:style(overflow: auto !important)", entryUnsupported, "procedural-cosmetic"},
		{"example.com#?#.ad:-abp-has(.x)", entryUnsupported, "extended-cosmetic"},
		{"example.com#$#body { overflow: auto }", entryUnsupported, "extended-cosmetic"},
		{"example.com##^script:has-text(ads)", entryUnsupported, "html-filtering"},
		{"example.com##.ad{color:red}", entryUnsupported, "css-injection"},
		{"example.com##.ad } .x", entryMalformed, "selector"},
		{"example.com#@#", entryMalformed, "selector"},
		{"example.com#?##id:has-text(x)", entryUnsupported, "extended-cosmetic"},
		{"example.com##body {cursor:default;}", entryUnsupported, "css-injection"},
		{"example.com##.x { remove: true; }", entryUnsupported, "css-injection"},
		{"#@#", entryMalformed, "selector"},
		{"#@#.ad", entryUnsupported, "generic-cosmetic-exception"},
		{"#?#.ad:-abp-has(.x)", entryUnsupported, "extended-cosmetic"},
		{"#$#body { overflow: auto }", entryUnsupported, "extended-cosmetic"},
		{"example.com##", entryMalformed, "selector"},
		{"example.com##+js(set, ads, false)", entryAccepted, "scriptlet"},
		{"example.com##+js(nowebrtc)", entryAccepted, "scriptlet"},
		{"example.com#@#+js(aopr, ads)", entryAccepted, "scriptlet-exception"},
		{"example.com##+js(trusted-click-element, button)", entryUnsupported, "scriptlet-unknown"},
		{"example.com##+js(nostif, ads)", entryUnsupported, "scriptlet-unknown"},
		{"example.com#@#+js(nostif, ads)", entryUnsupported, "scriptlet-exception-unknown"},
		{"example.com##+js(set-constant, ads)", entryUnsupported, "scriptlet-arguments"},
		{"example.com#@#+js()", entryUnsupported, "scriptlet-exception-all"},
		{"example.com##+js(set, ads", entryMalformed, "scriptlet"},
	}
	for _, tt := range tests {
		got := classifyEntry(tt.line)
		if got.Status != tt.status || got.Kind != tt.kind {
			t.Errorf("classifyEntry(%q) = %s/%s (%s), want %s/%s", tt.line, got.Status, got.Kind, got.Detail, tt.status, tt.kind)
		}
	}
}

// Classification must agree with what loading the line does to a rule set:
// some unsupported entries are stored even though their intended action is missing.
func TestClassifyEntryAgreesWithLoader(t *testing.T) {
	for _, line := range readCorpusLines(t, filepath.Join(compatDir, "corpus.txt")) {
		rs := NewRuleSet()
		rs.AddLine(line)
		stored := storedFilters(rs) > 0
		got := classifyEntry(line)
		// Distinguish storage from support for the requested action.
		storedWithoutSupport := got.Kind == "removeparam-exception-broadened" || got.Kind == "scriptlet-unknown" || got.Kind == "scriptlet-exception-unknown" ||
			got.Kind == "scriptlet-arguments" || got.Kind == "popup" || (got.Kind == "hosts-local" && got.Detail != "") || got.Kind == "hosts"
		if (got.Status == entryAccepted || storedWithoutSupport) != stored {
			t.Errorf("%q classified %s/%s but stored=%v", line, got.Status, got.Kind, stored)
		}
	}
}

func TestCensusConditionalSections(t *testing.T) {
	list := strings.Join([]string{
		"!#if env_firefox",
		"||firefox-only.example^",
		"!#else",
		"||not-firefox.example^",
		"!#endif",
		"!#if cap_html_filtering",
		"!#if !ext_ublock",
		"||nested-inactive.example^",
		"!#endif",
		"||html.example^",
		"!#endif",
	}, "\n")
	var got []string
	c, err := censusReader(strings.NewReader(list), func(n int, line string, e entryClass) {
		got = append(got, fmt.Sprintf("%d %s/%s", n, e.Status, e.Kind))
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"1 ignored/directive", "2 ignored/inactive-conditional", "3 ignored/directive",
		"4 accepted/hostname", "5 ignored/directive", "6 ignored/directive", "7 ignored/directive",
		"8 ignored/inactive-conditional", "9 ignored/directive", "10 accepted/hostname", "11 ignored/directive",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c.Lines != 11 || c.Status[entryAccepted] != 2 || c.Status[entryIgnored] != 9 {
		t.Fatalf("census = %+v", c)
	}

	// The loader must take the same branches.
	rs := NewRuleSet()
	if err := rs.LoadReader(strings.NewReader(list)); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"firefox-only.example": false, "not-firefox.example": true, "nested-inactive.example": false, "html.example": true} {
		if rs.IsHostBlocked(host) != want {
			t.Errorf("IsHostBlocked(%s) = %v, want %v", host, !want, want)
		}
	}
}

func TestCensusScriptletNames(t *testing.T) {
	list := "#@#+js(nostif, x)\na.example##+js(nostif, x)\nb.example##+js(nostif, y)\na.example#@#+js(nostif, x)\n" +
		"a.example##+js(aopr, x)\nb.example##+js(abort-on-property-read, x)\n"
	c, err := censusReader(strings.NewReader(list), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Scriptlets["nostif"]; got != (scriptletCount{Canonical: "nostif", Rules: 2, Exceptions: 2}) {
		t.Errorf("nostif = %+v", got)
	}
	if got := c.Scriptlets["aopr"]; got != (scriptletCount{Canonical: "abort-on-property-read", Implemented: true, Rules: 1}) {
		t.Errorf("aopr = %+v", got)
	}
	if got := c.Scriptlets["abort-on-property-read"]; got != (scriptletCount{Canonical: "abort-on-property-read", Implemented: true, Rules: 1}) {
		t.Errorf("abort-on-property-read = %+v", got)
	}
}

// TestCompatCorpus pins the classification of every line in the versioned
// corpus. Run with -update-compat after an intended change and review the diff.
func TestCompatCorpus(t *testing.T) {
	f, err := os.Open(filepath.Join(compatDir, "corpus.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b strings.Builder
	c, err := censusReader(f, func(n int, line string, e entryClass) {
		// Trimmed so blank corpus lines leave no trailing whitespace.
		b.WriteString(strings.TrimRight(fmt.Sprintf("%4d %-11s %-28s %s", n, e.Status, e.Kind, line), " ") + "\n")
	})
	if err != nil {
		t.Fatal(err)
	}
	b.WriteString("\n")
	b.WriteString(c.Format())
	compareGolden(t, filepath.Join(compatDir, "corpus.golden"), b.String())
}

// TestCompatSnapshots audits real filter lists from local snapshots named in
// testdata/compat/snapshots.txt. It is skipped unless
// UBLPROXY_COMPAT_SNAPSHOTS names the directory holding them.
func TestCompatSnapshots(t *testing.T) {
	dir := os.Getenv("UBLPROXY_COMPAT_SNAPSHOTS")
	if dir == "" {
		t.Skip("set UBLPROXY_COMPAT_SNAPSHOTS to a directory of list snapshots (see FILTER_COMPATIBILITY.md)")
	}
	manifestPath := filepath.Join(compatDir, "snapshots.txt")
	manifest := readManifest(t, manifestPath)
	for i, m := range manifest {
		t.Run(m.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, m.name+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			digest := hex.EncodeToString(sum[:])
			if digest != m.sha256 {
				if !*updateCompat {
					t.Fatalf("%s.txt has sha256 %s, manifest expects %s; refresh with -update-compat", m.name, digest, m.sha256)
				}
				manifest[i].sha256 = digest
			}
			c, err := censusReader(strings.NewReader(string(data)), nil)
			if err != nil {
				t.Fatal(err)
			}
			report := c.Format()
			t.Log("\n" + report)
			compareGolden(t, filepath.Join(compatDir, "snapshots", m.name+".golden"), report)
		})
	}
	if *updateCompat {
		writeManifest(t, manifestPath, manifest)
	}
}

type snapshot struct{ name, sha256, retrieved, url string }

const manifestHeader = "# name sha256 retrieved url — see FILTER_COMPATIBILITY.md\n"

func readManifest(t *testing.T, path string) []snapshot {
	t.Helper()
	var out []snapshot
	for _, line := range readCorpusLines(t, path) {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			t.Fatalf("%s: malformed line %q", path, line)
		}
		out = append(out, snapshot{f[0], f[1], f[2], f[3]})
	}
	return out
}

func writeManifest(t *testing.T, path string, manifest []snapshot) {
	t.Helper()
	var b strings.Builder
	b.WriteString(manifestHeader)
	for _, m := range manifest {
		fmt.Fprintf(&b, "%s %s %s %s\n", m.name, m.sha256, m.retrieved, m.url)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	if *updateCompat {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (create it with -update-compat)", err)
	}
	if !goldenEqual(string(want), got) {
		t.Errorf("%s differs; rerun with -update-compat and review the diff.\n%s", path, firstDiff(strings.ReplaceAll(string(want), "\r\n", "\n"), got))
	}
}

func TestGoldenIgnoresCRLF(t *testing.T) {
	if !goldenEqual("a\r\nb\r\n", "a\nb\n") {
		t.Fatal("CRLF checkout of a golden file must compare equal")
	}
	if goldenEqual("a\nb\n", "a\nc\n") {
		t.Fatal("different content must not compare equal")
	}
}

func goldenEqual(want, got string) bool {
	return strings.ReplaceAll(want, "\r\n", "\n") == got
}

func firstDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("line %d:\n- %s\n+ %s", i+1, a, b)
		}
	}
	return ""
}

func readCorpusLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		lines = append(lines, strings.TrimSpace(s.Text()))
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// TestCompatAudit reports on any local list files without pinning versions.
// UBLPROXY_COMPAT_AUDIT is a list of files or directories (of *.txt)
// separated by the OS path-list separator. UBLPROXY_COMPAT_REPORT optionally
// names a file that receives the census plus every entry that is not
// accepted, with its line number and reason. See FILTER_COMPATIBILITY.md.
func TestCompatAudit(t *testing.T) {
	spec := os.Getenv("UBLPROXY_COMPAT_AUDIT")
	if spec == "" {
		t.Skip("set UBLPROXY_COMPAT_AUDIT to list files or directories (see FILTER_COMPATIBILITY.md)")
	}
	var paths []string
	for _, p := range filepath.SplitList(spec) {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			paths = append(paths, p)
			continue
		}
		matches, err := filepath.Glob(filepath.Join(p, "*.txt"))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, matches...)
	}
	if len(paths) == 0 {
		t.Fatalf("no list files in %s", spec)
	}
	var report strings.Builder
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var details strings.Builder
		c, err := censusReader(f, func(n int, line string, e entryClass) {
			if e.Status != entryAccepted && e.Kind != "blank" && e.Kind != "comment" {
				fmt.Fprintf(&details, "%s:%d %s/%s %s", path, n, e.Status, e.Kind, line)
				if e.Detail != "" {
					fmt.Fprintf(&details, " (%s)", e.Detail)
				}
				details.WriteString("\n")
			}
		})
		f.Close()
		if err != nil {
			t.Errorf("%s: %v", path, err)
		}
		summary := "== " + path + "\n" + c.Format()
		t.Log("\n" + summary)
		report.WriteString(summary + "\n" + details.String() + "\n")
	}
	if out := os.Getenv("UBLPROXY_COMPAT_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(report.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
