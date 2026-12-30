package blocklist

import "strings"

type SourceEntry struct {
	Source string `json:"source"`
	Text   string `json:"text"`
}

func isSourceRule(line string) bool {
	return line != "" && line[0] != '!' && line[0] != '[' && (line[0] != '#' || strings.HasPrefix(line, "##"))
}

// SourceEntries returns every contributing source for a matched filter. A
// hostname index intentionally coalesces duplicates; their identities do not.
func (rs *RuleSet) SourceEntries(rule string) []SourceEntry {
	if rs == nil {
		return nil
	}
	return append([]SourceEntry(nil), rs.sourceEntries[rule]...)
}

func (rs *RuleSet) ContainsSourceEntry(entry SourceEntry) bool {
	return rs != nil && rs.sourceCatalog[entry]
}

func (rs *RuleSet) AllSourceEntries() []SourceEntry {
	var result []SourceEntry
	if rs != nil {
		for entry := range rs.sourceCatalog {
			result = append(result, entry)
		}
	}
	return result
}

// MatchHostExceptionRule uses the existing host-exception semantics, including
// type options, while retaining the actual matching rule for Activity.
func (rs *RuleSet) MatchHostExceptionRule(host string) (string, bool) {
	if rs == nil {
		return "", false
	}
	rawURL := "https://" + host + "/"
	lowerURL := strings.ToLower(rawURL)
	ctx := MatchContext{anyType: true}
	if rule := rs.matchDomainIndexedFiltered(rs.domainExc, extractHostFromURL(lowerURL), rawURL, lowerURL, ctx, false); rule != nil {
		return rule.raw, true
	}
	for _, rule := range rs.exceptions {
		if rule.matchWithContextLower(rawURL, lowerURL, ctx) {
			return rule.raw, true
		}
	}
	return "", false
}
