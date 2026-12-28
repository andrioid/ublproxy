package blocklist

import (
	"errors"
	"fmt"
	"strings"
)

// ErrPassthroughScope is returned for a passthrough rule (@@||host^). It
// exempts the whole host from decryption (RULE-06), and $domain= would make it
// an ordinary exception, so the host would be decrypted again. Callers keep
// such a rule unchanged.
var ErrPassthroughScope = errors.New("passthrough rules apply to the whole site; leave the site empty")

// cosmeticSeparators are the separators between a cosmetic rule's sites and
// its body ("example.com##.ad").
var cosmeticSeparators = []string{"##", "#@#", "#?#", "#$#", "#@?#", "#@$#"}

// ScopeRule limits a filter rule to one site (RULE-01), the way the portal's
// "domain" field promises: "##.ad" on example.com becomes "example.com##.ad"
// and "||ads.net^" becomes "||ads.net^$domain=example.com". A rule that
// already names exactly that site is returned unchanged. A rule naming other
// sites, or a site that isn't a single hostname, is an error instead of being
// silently widened or narrowed. An empty domain leaves the rule as it is.
func ScopeRule(line, domain string) (string, error) {
	line = strings.TrimSpace(line)
	if domain == "" {
		return line, nil
	}
	// Before the site is checked, so a stored passthrough rule is kept
	// even when its site is malformed.
	if isPassthroughRule(line) {
		return "", ErrPassthroughScope
	}
	domain, err := normalizeScopeDomain(domain)
	if err != nil {
		return "", err
	}

	if sep := cosmeticSeparatorIndex(line); sep >= 0 {
		sites := line[:sep]
		if sites == "" {
			return domain + line, nil
		}
		if strings.TrimSuffix(strings.ToLower(sites), ".") == domain {
			return domain + line[sep:], nil
		}
		return "", fmt.Errorf("rule already applies to %s; leave the site empty or make them match", sites)
	}

	if _, ok := parseHostsFileLine(line); ok {
		return "", errors.New("hosts-file entries can't be limited to a site")
	}

	idx := optionsIndex(strings.TrimPrefix(line, "@@"))
	if idx < 0 {
		return line + "$domain=" + domain, nil
	}
	if strings.HasPrefix(line, "@@") {
		idx += 2
	}
	// Options are split and trimmed the way parseOptions reads them. Every
	// domain= and from= must name exactly this site.
	scoped := false
	for _, opt := range strings.Split(line[idx+1:], ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(opt), "=")
		if !ok || (name != "domain" && name != "from") {
			continue
		}
		if strings.TrimSuffix(strings.ToLower(value), ".") != domain {
			return "", fmt.Errorf("rule already applies to %s; leave the site empty or make them match", value)
		}
		scoped = true
	}
	if scoped {
		return line, nil
	}
	return line + ",domain=" + domain, nil
}

func cosmeticSeparatorIndex(line string) int {
	best := -1
	for _, sep := range cosmeticSeparators {
		if i := strings.Index(line, sep); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

// normalizeScopeDomain lowercases a hostname and drops a trailing dot, and
// refuses anything that would change a rule's meaning once spliced into it,
// such as lists ("a.com,b.com"), negations ("~a.com") or rule syntax.
func normalizeScopeDomain(domain string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("site %q is not a hostname", domain)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" {
			return "", fmt.Errorf("site %q is not a hostname", domain)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("site %q is not a hostname", domain)
			}
		}
	}
	return d, nil
}

// isPassthroughRule reports whether an exception exempts its own host from
// decryption, using the same check the proxy does (MatchesExceptionHost)
// rather than guessing from the syntax.
func isPassthroughRule(line string) bool {
	rest, ok := strings.CutPrefix(line, "@@")
	if !ok {
		return false
	}
	host := patternHost(rest)
	if host == "" {
		return false
	}
	rs := NewRuleSet()
	rs.AddLine(line)
	return rs.MatchesExceptionHost(host)
}

// patternHost returns the host a network pattern starts with
// ("||bank.com^" and "|https://bank.com/" give "bank.com"), or "".
func patternHost(pattern string) string {
	if p, ok := strings.CutPrefix(pattern, "||"); ok {
		pattern = p
	} else if p, ok := strings.CutPrefix(pattern, "|"); ok {
		_, after, found := strings.Cut(p, "://")
		if !found {
			return ""
		}
		pattern = after
	} else {
		return ""
	}
	end := strings.IndexFunc(pattern, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.')
	})
	if end >= 0 {
		pattern = pattern[:end]
	}
	return strings.ToLower(pattern)
}
