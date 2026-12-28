package blocklist

import (
	"errors"
	"fmt"
	"strings"
)

// ErrExceptionScope is returned for a network exception (@@...). Any of them
// may exempt a host from decryption (RULE-06, MatchesExceptionHost), and
// $domain= would turn that off, so the host would be decrypted again. Callers
// keep such a rule unchanged; users can write $domain= into it themselves.
var ErrExceptionScope = errors.New("exception rules (@@) can't be limited with a site; leave the site empty and add $domain= to the rule instead")

// cosmeticSeparators are the separators between a cosmetic rule's sites and
// its body ("example.com##.ad").
var cosmeticSeparators = []string{"##", "#@#", "#?#", "#$#", "#@?#", "#@$#"}

// ScopeRule limits a filter rule to one site (RULE-01), the way the portal's
// "domain" field promises: "##.ad" on example.com becomes "example.com##.ad"
// and "||ads.net^" becomes "||ads.net^$domain=example.com". A rule that
// already names exactly that site is returned unchanged. A rule naming other
// sites, or a site that isn't a single hostname, is an error instead of being
// silently widened or narrowed. Network exceptions are never rewritten
// (ErrExceptionScope). An empty domain leaves the rule as it is.
func ScopeRule(line, domain string) (string, error) {
	line = strings.TrimSpace(line)
	if domain == "" {
		return line, nil
	}
	// Before the site is checked, so a stored exception is kept even when
	// its site is malformed.
	if strings.HasPrefix(line, "@@") {
		return "", ErrExceptionScope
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

	idx := optionsIndex(line)
	if idx < 0 {
		return line + "$domain=" + domain, nil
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
