// Render the shipped Go setup template with synthetic configuration only.
// Output stays in tmp/; the browser fixture server never contacts a real proxy.
package main

import (
	"html/template"
	"os"
	"path/filepath"
)

func main() {
	source, err := os.ReadFile("static/setup.gohtml")
	must(err)
	tmpl, err := template.New("setup").Parse(string(source))
	must(err)
	for _, fixture := range []struct {
		name                  string
		Transparent           bool
		PortalURL, HttpOrigin string
	}{
		{"explicit", false, "https://proxy.example.test:8443", "http://proxy.example.test:8080"},
		{"transparent", true, "https://proxy.example.test:8443", "http://proxy.example.test:8080"},
		{"unavailable", true, "", "http://192.0.2.10:8080"},
	} {
		must(os.MkdirAll("tmp/portal-review", 0755))
		file, err := os.Create(filepath.Join("tmp/portal-review", "setup-"+fixture.name+".html"))
		must(err)
		must(tmpl.Execute(file, fixture))
		must(file.Close())
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
