package main

import "ublproxy/internal/blocklist"

type ruleDecision struct {
	Text     string
	Scope    string
	Sources  []blocklist.SourceEntry
	Revision int64
}

func personalDecision(text string) ruleDecision { return ruleDecision{Text: text, Scope: "personal"} }
func networkDecision(rs *blocklist.RuleSet, text string) ruleDecision {
	decision := ruleDecision{Text: text, Scope: "network"}
	if rs != nil {
		decision.Sources = rs.SourceEntries(text)
		decision.Revision = rs.SourceRevision
	}
	return decision
}

func (p *proxyHandler) passthroughDecision(clientIP, host string) (ruleDecision, bool) {
	personal := p.getUserRules(p.credentialForIP(clientIP))
	if rule, ok := personal.MatchHostExceptionRule(host); ok {
		return personalDecision(rule), true
	}
	baseline := p.getBaselineRules()
	if rule, ok := baseline.MatchHostExceptionRule(host); ok {
		return networkDecision(baseline, rule), true
	}
	return ruleDecision{}, false
}
