package blocklist

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Use the same requests for the small offline corpus and the optional full list.
// All credentials and signed-link fields are synthetic.
const (
	callback  = "https://login.test/callback?code=a%2Bb&state=state%2Fvalue&redirect_uri=https%3A%2F%2Fapp.test%2F%3Futm_source%3Dnested&client_id=client&scope=openid&nonce=x&session_state=x"
	download  = "https://files.test/get?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=example&X-Amz-Date=20260101T000000Z&file=two%20words"
	searchURL = "https://example.org/shop?q=red+shoes&size=1&size=2&flag&empty=&v=%2B"
)

var cleanupCases = []struct {
	name              string
	typ               ResourceType
	domain, raw, want string
}{
	{"ordinary", ResourceDocument, "", "https://example.org/?utm_source=a&gclid=q&fbclid=b&color=red", "https://example.org/?color=red"},
	{"login", ResourceDocument, "", callback, callback},
	{"nested", ResourceDocument, "", callback + "&utm_source=outside", callback},
	{"download", ResourceDocument, "", download, download},
	{"signed", ResourceDocument, "", download + "&utm_source=keep&gclid=x", download + "&utm_source=keep&gclid=x"},
	{"repeated", ResourceDocument, "", searchURL + "&UtM_sourCe=a&gclid=x", searchURL},
	{"value", ResourceDocument, "", "https://example.org/?source=google%70s&source=user", "https://example.org/?source=user"},
	{"script", ResourceScript, "news.test", "https://example.org/site.js?v=1&utm_source=test", "https://example.org/site.js?v=1&utm_source=test"},
	{"unknown", 0, "", "https://example.org/?utm_source=test", "https://example.org/?utm_source=test"},
	{"include", ResourceDocument, "store.steampowered.com", "https://store.steampowered.com/app/123?snr=remove&v=1", "https://store.steampowered.com/app/123?v=1"},
	{"exclude", ResourceDocument, "www.amazon.com", "https://www.amazon.com/?smid=keep", "https://www.amazon.com/?smid=keep"},
	{"exception", ResourceDocument, "", "https://example.org/?mkt_unsubscribe=yes&mkt_tok=keep&gclid=drop", "https://example.org/?mkt_unsubscribe=yes&mkt_tok=keep"},
}

func cleanupList(tb testing.TB) *RuleSet {
	tb.Helper()
	rs := NewRuleSet()
	if path := os.Getenv("UBLPROXY_URL_LIST"); path != "" {
		if err := rs.LoadFile(path); err != nil {
			tb.Fatal(err)
		}
	} else {
		for _, line := range []string{
			"$removeparam=gclid",
			"$removeparam=fbclid",
			"$doc,removeparam=/^utm_.*$/i",
			"$removeparam=/^source=googleps$/",
			"$doc,removeparam=snr,domain=steampowered.com",
			"$doc,removeparam=smid,domain=~amazon.*",
			"$removeparam=mkt_tok",
			"@@^mkt_unsubscribe=$removeparam=mkt_tok",
		} {
			rs.AddLine(line)
		}
	}
	if n := rs.ParseErrors(); n != 0 {
		tb.Fatalf("%d parse errors", n)
	}
	return rs
}

func TestCleanupCompatibility(t *testing.T) {
	rs := cleanupList(t)
	for _, tc := range cleanupCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := MatchContext{ResourceType: tc.typ, PageDomain: tc.domain, Method: "GET"}
			if got := rs.ApplyRemoveParams(tc.raw, ctx); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func BenchmarkQueryCleanup(b *testing.B) {
	rs := cleanupList(b)
	for _, tc := range cleanupCases {
		b.Run(tc.name, func(b *testing.B) {
			ctx := MatchContext{ResourceType: tc.typ, PageDomain: tc.domain, Method: "GET"}
			if got := rs.ApplyRemoveParams(tc.raw, ctx); got != tc.want {
				b.Fatalf("got %q, want %q", got, tc.want)
			}
			for b.Loop() {
				rs.ApplyRemoveParams(tc.raw, ctx)
			}
		})
	}
}

// PERF-01: unrelated literal rules must not grow per-request storage.
func TestCleanupUnrelatedKeys(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("$removeparam=drop")
	cost := func() float64 {
		return testing.AllocsPerRun(30, func() {
			if got := rs.ApplyRemoveParams("https://example.org/?keep=1&drop=x", MatchContext{}); !strings.HasSuffix(got, "?keep=1") {
				t.Fatal(got)
			}
		})
	}
	before := cost()
	for i := range 3000 {
		rs.AddLine(fmt.Sprintf("$removeparam=key%d", i))
	}
	if after := cost(); after > before+1 {
		t.Errorf("allocations grew from %.0f to %.0f", before, after)
	}
}

// Matching a request with an HTTP method should not allocate per rule
// when none of the rules tests the method.
func TestCleanupMethodAllocations(t *testing.T) {
	rs := NewRuleSet()
	var raw strings.Builder
	raw.WriteString("https://example.org/?q=a")
	for i := range 100 {
		fmt.Fprintf(&raw, "&key%d=x", i)
		rs.AddLine(fmt.Sprintf("$removeparam=key%d", i))
	}
	cost := func(method string) float64 {
		return testing.AllocsPerRun(30, func() {
			rs.ApplyRemoveParams(raw.String(), MatchContext{Method: method})
		})
	}
	if with, without := cost("GET"), cost(""); with > without+1 {
		t.Errorf("GET allocated %.0f more objects than an unknown method", with-without)
	}
}

func TestCleanupRepeatedKey(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("$removeparam=ref,method=post")
	rs.AddLine("$removeparam=drop")
	cost := func(n int) float64 {
		raw := "https://example.org/?" + strings.Repeat("ref=x&drop=1&", n) + "ref=y"
		want := "https://example.org/?" + strings.Repeat("ref=x&", n) + "ref=y"
		return testing.AllocsPerRun(30, func() {
			if got := rs.ApplyRemoveParams(raw, MatchContext{Method: "GET"}); got != want {
				t.Fatal(got)
			}
		})
	}
	if one, many := cost(1), cost(100); many > one+2 {
		t.Errorf("repeated keys grew allocations from %.0f to %.0f", one, many)
	}
}

func BenchmarkCleanupScaling(b *testing.B) {
	for _, n := range []int{1, 100, 3000} {
		b.Run(fmt.Sprintf("unrelated/%d", n), func(b *testing.B) {
			rs := NewRuleSet()
			for i := range n {
				rs.AddLine(fmt.Sprintf("$removeparam=key%d", i))
			}
			raw := "https://example.org/?keep=x"
			for b.Loop() {
				if rs.ApplyRemoveParams(raw, MatchContext{}) != raw {
					b.Fatal("unexpected removal")
				}
			}
		})
		b.Run(fmt.Sprintf("repeated/%d", n), func(b *testing.B) {
			rs := NewRuleSet()
			rs.AddLine("absent$removeparam=ref")
			raw := "https://example.org/?" + strings.Repeat("ref=x&", n) + "ref=y"
			for b.Loop() {
				if rs.ApplyRemoveParams(raw, MatchContext{}) != raw {
					b.Fatal("unexpected removal")
				}
			}
		})
	}
}

func TestCleanupSignedQueries(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("$removeparam,important")
	const base = "https://files.test/get"
	for _, tc := range []struct {
		query  string
		signed bool
	}{
		{"X-Amz-Signature=x&X-Amz-Algorithm=AWS4-HMAC-SHA256", true},
		{"X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=x", true},
		{"Signature=x&Expires=123&Key-Pair-Id=k", true},
		{"Signature=x&Key-Pair-Id=k&Policy=p", true},
		{"Signature=x&Expires=123", false},
		{"X-Amz-Signature=&X-Amz-Algorithm=AWS4-HMAC-SHA256", false},
		{"X-Amz-Signature=x&X-Goog-Algorithm=GOOG4-RSA-SHA256", false},
		{"next=X-Amz-Signature=x&X-Amz-Algorithm=AWS4-HMAC-SHA256", false},
	} {
		raw := base + "?" + tc.query + "&utm_source=a"
		want := base
		if tc.signed {
			want = raw
		}
		if got := rs.ApplyRemoveParams(raw, MatchContext{}); got != want {
			t.Errorf("%s: got %s want %s", tc.query, got, want)
		}
	}
}
