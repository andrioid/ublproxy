package blocklist

import (
	"errors"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// storedFilters counts everything the loader kept, of every kind.
func storedFilters(rs *RuleSet) int {
	count := rs.HostCount() + rs.RuleCount() + len(rs.exceptions) + len(rs.badfilters) + len(rs.removeParamExc) + len(rs.cspRules) + len(rs.cspExceptions) + len(rs.permRules) + len(rs.permExceptions) + len(rs.headerRules) + len(rs.headerExceptions) + len(rs.redirectRules) + len(rs.redirectExc) + len(rs.elemHideRules) + len(rs.scriptletRules)
	for _, entries := range rs.removeParamRules {
		count += len(entries)
	}
	for _, entries := range rs.domainExc {
		count += len(entries)
	}
	return count
}

// ValidateEntry accepts one entry the loader can actually apply (NET-10), not
// comments, directives, ignored syntax or a scanner-truncated custom entry.
// Public list parsing remains tolerant; this is only for administrator edits.
func ValidateEntry(line string) (bool, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return false, errors.New("one applicable rule is required")
	}
	// An invalid hosts-file entry otherwise falls through to a literal URL
	// pattern containing spaces, which cannot match ordinary request URLs.
	if strings.HasPrefix(line, "0.0.0.0 ") || strings.HasPrefix(line, "127.0.0.1 ") {
		if _, ok := parseHostsFileLine(line); !ok {
			return false, errors.New("hosts-file entry does not block a supported hostname")
		}
	}
	rs := NewRuleSet()
	if err := rs.LoadReader(strings.NewReader(line)); err != nil {
		return false, errors.New("rule exceeds the supported line length")
	}
	if rs.ParseErrors() > 0 {
		return false, errors.New("rule is invalid or uses unsupported filter syntax")
	}
	if storedFilters(rs) == 0 {
		return false, errors.New("entry does not produce an applicable filter rule")
	}
	for _, r := range rs.scriptletRules {
		name := r.Name
		if canonical, ok := scriptletAliases[name]; ok {
			name = canonical
		}
		if _, ok := scriptletLibrary[name]; !ok || (!r.Exception && ScriptletSource(r.Name, r.Args) == "") {
			return false, errors.New("scriptlet name or arguments are unsupported")
		}
	}
	for _, r := range rs.elemHideRules {
		return IsWholePageHiding(line) && !oneEffectiveSite(r.IncludeDomains), nil
	}
	if target := normalizeBadfilterTarget(line); target != "" && target != line {
		if _, err := ValidateEntry(target); err != nil {
			return false, err
		}
	}
	pattern := strings.TrimPrefix(line, "@@")
	if index := optionsIndex(pattern); index >= 0 {
		// Tolerant subscriptions keep some exceptions with unknown options.
		// Administrator edits must describe behavior this proxy can enforce.
		if rule, err := Compile(pattern); err == nil {
			if rule.options.Unsupported != "" || rule.options.IncludeTypes == ResourcePopup {
				return false, errors.New("rule options cannot be enforced by this proxy")
			}
		}
		pattern = pattern[:index]
	}
	if strings.HasPrefix(pattern, "||") {
		rule, err := Compile(pattern)
		if err != nil || !singleHost(rule.domainSuffix) {
			return false, errors.New("domain anchor cannot match a supported hostname")
		}
	}
	// These explicitly approved dot spellings need confirmation even though
	// dot-free hosts/paths prevent them passing every URL probe. Keep the
	// existing probe threshold and other literal handling unchanged.
	broad := strings.Trim(pattern, "*") == "" || pattern == "." || pattern == "*.*" || pattern == "*." || pattern == ".*"
	switch strings.ToLower(strings.Trim(pattern, "|*")) {
	case "", "^", "://", "http", "https", "http:", "https:", "http://", "https://", "ws://", "wss://", "//":
		broad = true
	}
	if strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		expr := strings.TrimSuffix(strings.TrimPrefix(pattern, "/"), "/")
		switch expr {
		case "", ".", ".*", ".+", "^", "$", "^.*", ".*$", "^.*$", "^.+$":
			broad = true
		}
	}
	if rule, err := Compile(strings.TrimPrefix(line, "@@")); err == nil {
		broad = broad || matchesWholeProtocol(rule)
		if broad && (oneEffectiveSite(rule.options.IncludeDomains) || oneEffectiveSite(rule.options.IncludeTo)) {
			broad = false
		}
	}

	return broad, nil
}

// IsWholePageHiding identifies obvious roots and their bare universal child/
// descendant chains, including top-level selector-list arms. It is not a full CSS
// evaluator; quoted attributes, functions and targeted descendants stay unchanged.
// Cosmetic exceptions unhide elements and retain their existing handling.
func IsWholePageHiding(line string) bool {
	rule := parseElementHideRule(strings.TrimSpace(line))
	if rule == nil || rule.Exception {
		return false
	}
	selector := rule.Selector
	root := func(part string) bool {
		parts := strings.Fields(strings.ToLower(strings.ReplaceAll(part, ">", " > ")))
		if len(parts) == 0 {
			return false
		}
		switch parts[0] {
		case "body", "html", "*", ":root":
		default:
			return false
		}
		for i := 1; i < len(parts); i++ {
			if parts[i] == ">" {
				i++
				if i == len(parts) {
					return false
				}
			}
			if parts[i] != "*" {
				return false
			}
		}
		return true
	}
	start, depth := 0, 0
	var quote byte
	for i := 0; i < len(selector); i++ {
		c := selector[i]
		if c == '\\' {
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[', '(':
			depth++
		case ']', ')':
			depth--
		case ',':
			if depth == 0 {
				if root(selector[start:i]) {
					return true
				}
				start = i + 1
			}
		}
	}
	return root(selector[start:])
}

// Supplement obvious spellings with the actual URL matcher (NET-10). Requiring
// every varied URL within any one protocol catches protocol-wide rules even
// when they do not match other protocols. Match deliberately ignores contextual
// options: a network-wide type/method restriction still needs confirmation;
// effective single-site restrictions are handled separately above.
// This finite sample is a warning heuristic, not a proof about arbitrary regex.
func matchesWholeProtocol(rule *Rule) bool {
	for _, scheme := range []string{"http", "https", "ws", "wss"} {
		all := true
		for _, destination := range []string{
			"a.invalid",
			"z9.test/",
			"news.example.org/index.html",
			"deep.shop.example.net:8443/path/no-extension",
			"static.example.com/assets/file.js?v=2",
			"192.0.2.9/0?x=1",
			"[2001:db8::7]:9443/A_B/c%20d",
			"localhost/image.png?Size=LARGE",
			"xn--bcher-kva.example/?empty",
		} {
			if !rule.Match(scheme + "://" + destination) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func singleHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, c := range host {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// A public suffix (including a private hosting suffix) is not one site. Unknown
// suffixes are ambiguous and keep the confirmation requirement. Reuse the
// project's pinned x/net data instead of changing subscription matching.
func effectiveSite(host string) bool {
	host = strings.ToLower(host)
	if !singleHost(host) {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if !icann && !strings.Contains(suffix, ".") {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func oneEffectiveSite(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	site := ""
	for _, host := range hosts {
		if !effectiveSite(host) {
			return false
		}
		current, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(host))
		if err != nil {
			return false
		}
		if site != "" && site != current {
			return false
		}
		site = current
	}
	return true
}
