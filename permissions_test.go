package main

import (
	"net/http"
	"slices"
	"testing"
)

func TestPermissionsPolicyComposition(t *testing.T) {
	for _, tc := range []struct {
		name               string
		site, rules, added []string
	}{
		{"reporting denial", nil, []string{`camera=();report-to="violations"`, "camera=(self)"}, []string{`camera=();report-to="violations"`}},
		{"preserve site reporting", []string{`camera=();report-to="a,b"`}, []string{"camera=()"}, nil},
		{"spaced denial", []string{"camera=(self)"}, []string{"camera=( )"}, []string{"camera=( )"}},
		{"preserve escaped reporting parameter", []string{`camera=(self);report-to="a\",b"`}, []string{"camera=()"}, []string{`camera=();report-to="a\",b"`}},
		{"keep site denial", []string{"camera=()"}, []string{"camera=(self)"}, nil},
		{"multiple lines", []string{"camera=*", "camera=(), microphone=()"}, []string{"camera=(self), geolocation=(), microphone=*"}, []string{"geolocation=()"}},
		{"narrow wildcard", []string{"camera=*, geolocation=(self)"}, []string{"camera=(self), geolocation=()"}, []string{"camera=(self), geolocation=()"}},
		{"deny wins within rule", nil, []string{"camera=(), camera=(self)"}, []string{"camera=()"}},
		{"deny wins across rules", nil, []string{"camera=(self)", "camera=()", "camera=*"}, []string{"camera=(self)", "camera=()"}},
		{"keep unrelated delegation", []string{`camera=("https://video.test"), microphone=();report-to="a,b"`}, []string{`microphone=(self), geolocation=(self "https://maps.test")`}, []string{`geolocation=(self "https://maps.test")`}},
		{"bad addition cannot invalidate site policy", []string{"camera=()"}, []string{"broken=(self", "geolocation=()"}, []string{"geolocation=()"}},
		{"avoid redundant denial", []string{"camera=()"}, []string{"camera=()"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{Header: make(http.Header), Trailer: make(http.Header)}
			for _, v := range tc.site {
				resp.Header.Add("Permissions-Policy", v)
			}
			resp.Header.Set("ETag", `"original"`)
			resp.Trailer.Set("ETag", `"original"`)
			changed := (modifierPolicies{permissions: tc.rules}).applyTo(resp)
			if got, want := resp.Header.Values("Permissions-Policy"), slices.Concat(tc.site, tc.added); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
			wantChange := len(tc.added) > 0
			if changed != wantChange || (resp.Header.Get("ETag") == "") != wantChange || (resp.Trailer.Get("ETag") == "") != wantChange {
				t.Error("modification state or validators disagree with applied directives")
			}
		})
	}
}
