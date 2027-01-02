package main

import (
	"net/http"
	"regexp"
	"strings"
)

// A malformed dictionary member can invalidate the whole Permissions-Policy
// field. Accept the common allowlist forms and optional reporting group.
const (
	permissionString = `"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\["\\])*"`
	permissionItem   = `(?:self|` + permissionString + `)`
	permissionList   = `(?:\*|\( *(?:` + permissionItem + `(?: +` + permissionItem + `)*)? *\))`
)

var permissionDirective = regexp.MustCompile(`^([a-z][a-z0-9-]*)=(` + permissionList + `)((?:; *report-to=` + permissionString + `)?)$`)

type permissionPolicy struct {
	allow     string
	reporting string
}

func parsePermission(member string) (string, permissionPolicy, bool) {
	parts := permissionDirective.FindStringSubmatch(member)
	if parts == nil {
		key, _, _ := strings.Cut(member, "=")
		return strings.TrimSpace(key), permissionPolicy{}, false
	}
	allow := parts[2]
	if strings.Trim(allow, "() ") == "" {
		allow = "()"
	}
	return parts[1], permissionPolicy{allow, parts[3]}, true
}

// Permissions-Policy is a structured dictionary. The last occurrence of a
// feature wins even across header lines (RFC 9651 §4.2.2). Keep earlier
// restrictions unless the new value is demonstrably more restrictive.
func addPermissionsPolicy(h http.Header, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	current := make(map[string]permissionPolicy)
	for _, line := range h.Values("Permissions-Policy") {
		for line != "" {
			member, rest := nextHeaderMember(line)
			key, policy, _ := parsePermission(member)
			current[key] = policy
			line = rest
		}
	}
	changed := false
	for _, line := range rules {
		var add []string
		for line != "" {
			member, rest := nextHeaderMember(line)
			line = rest
			key, next, ok := parsePermission(member)
			if !ok {
				continue
			}
			if prev, exists := current[key]; exists {
				if prev.allow == next.allow || (prev.allow != "*" && next.allow != "()") {
					continue
				}
				if prev.reporting != "" {
					member = strings.TrimSuffix(member, next.reporting) + prev.reporting
					next.reporting = prev.reporting
				}
			}
			current[key] = next
			add = append(add, member)
		}
		if len(add) > 0 {
			h.Add("Permissions-Policy", strings.Join(add, ", "))
			changed = true
		}
	}
	return changed
}
