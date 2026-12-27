package main

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed static/bootstrap.js
var bootstrapJS string

//go:embed static/picker.js
var pickerJS string

// bootstrapScriptTag generates the inline <script> tag with the portal URL
// and page host embedded. Returns empty string if there is no
// session for this client (user hasn't authenticated on the portal).
func (p *proxyHandler) bootstrapScriptTag(clientIP, host string) string {
	if p.sessions == nil || p.portalOrigin == "" {
		return ""
	}

	if p.sessions.Get(clientIP) == nil {
		return ""
	}

	// JSON string literals also escape HTML delimiters in inline scripts.
	portal, _ := json.Marshal(p.portalOrigin)
	pageHost, _ := json.Marshal(host)
	script := strings.NewReplacer("__UBLPROXY_PORTAL__", string(portal),
		"__UBLPROXY_HOST__", string(pageHost)).Replace(bootstrapJS)

	return "<script>" + script + "</script>"
}
