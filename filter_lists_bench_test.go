package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
)

// BenchmarkFilterLists measures the engine without network, disk or browser
// latency. Keep the two probes in every run so the hit paths stay comparable.
func BenchmarkFilterLists(b *testing.B) {
	inputs := []string{"||" + benchAdHost + "^\n##.ad-late\n"}
	paths := os.Getenv("BENCH_FILTER_LISTS")
	if paths != "" {
		for _, path := range filepath.SplitList(paths) {
			data, err := os.ReadFile(path)
			if err != nil {
				b.Fatal(err)
			}
			inputs = append(inputs, string(data))
		}
	} else {
		var rules strings.Builder
		rules.WriteString("*$removeparam=utm_source\n")
		for i := range 5000 {
			fmt.Fprintf(&rules, "||tracker%d.example^\n||cdn.example/path%d/\n##.promo-%d\n", i, i, i)
		}
		inputs = append(inputs, rules.String())
	}
	load := func(b *testing.B) *blocklist.RuleSet {
		rs := blocklist.NewRuleSet()
		for _, input := range inputs {
			if err := rs.LoadReader(strings.NewReader(input)); err != nil {
				b.Fatal(err)
			}
		}
		rs.PrepareElementHiding()
		return rs
	}
	b.Run("load", func(b *testing.B) {
		for b.Loop() {
			load(b)
		}
		// B/op counts allocations, including temporary objects. Separately
		// estimate the live heap occupied by one prepared ruleset.
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		rs := load(b)
		runtime.GC()
		runtime.ReadMemStats(&after)
		runtime.KeepAlive(rs)
		runtime.KeepAlive(inputs)
		b.ReportMetric(float64(after.HeapAlloc)-float64(before.HeapAlloc), "retained-B")
	})
	rs := load(b)
	ctx := blocklist.MatchContext{PageDomain: benchHost, ResourceType: blocklist.ResourceScript, Method: "GET"}
	const query = "https://static.bench.test/site.js?v=1&utm_source=test"
	if paths == "" && rs.ApplyRemoveParams(query, ctx) != "https://static.bench.test/site.js?v=1" {
		b.Fatal("synthetic query must remove utm_source and preserve v")
	}
	for name, url := range map[string]string{
		"host":  "https://" + benchAdHost + "/ad.js",
		"query": query,
	} {
		b.Run("match/"+name, func(b *testing.B) {
			for b.Loop() {
				rs.ShouldBlockRequest(rs.ApplyRemoveParams(url, ctx), ctx)
			}
		})
	}
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)
	for _, variant := range []string{"fast-nomatch", "staged-late"} {
		b.Run("html/"+variant, func(b *testing.B) {
			page := new(benchOrigin).page(variant)
			filter := func() int {
				resp := &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": {"text/html"}},
					Body:       io.NopCloser(strings.NewReader(page)),
				}
				body, stats := p.applyElementHiding(resp, benchHost, "127.0.0.1")
				if !stats.Modified {
					return 0
				}
				return len(body) - len(page)
			}
			// Build the proxy's lazy selector index outside the timed loop.
			delta := filter()
			for b.Loop() {
				filter()
			}
			b.ReportMetric(float64(delta), "injected-B")
		})
	}
}
