package main

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

type activityDraft struct {
	CustomRuleID string `json:"customRuleId,omitempty"`
	Scope        string `json:"scope"`
	Action       string `json:"action"`
	Rule         string `json:"rule"`
	Source       string `json:"source,omitempty"`
	Effect       string `json:"effect"`
	Passthrough  bool   `json:"passthrough"`
	Revision     int64  `json:"revision"`
}

func (a *apiHandler) handleNetworkDraft(w http.ResponseWriter, r *http.Request, sess *store.Session) {
	var request struct {
		EntryID uint64 `json:"entryId"`
		Feed    string `json:"feed"`
		Scope   string `json:"scope"`
		Action  string `json:"action"`
		Source  string `json:"source"`
		Text    string `json:"text"`
	}
	if err := readJSON(w, r, &request); err != nil || (request.Scope != "personal" && request.Scope != "network") {
		writeJSON(w, 400, errorResponse{"choose personal or network scope explicitly"})
		return
	}
	entry, ok := a.activityLog.Entry(request.EntryID)
	if request.Feed == "allowed-hosts" {
		host, found := a.allowedHosts.Entry(request.EntryID)
		if request.Action != "block" {
			writeJSON(w, 400, errorResponse{"allowed hostnames support reviewed host-wide blocking only"})
			return
		}
		entry, ok = ActivityEntry{Host: host.Host, Type: "allowed-host"}, found
	} else if request.Feed != "" {
		writeJSON(w, 400, errorResponse{"unknown activity list"})
		return
	}
	if !ok {
		writeJSON(w, 409, errorResponse{"activity entry expired; reload"})
		return
	}
	state, err := a.store.NetworkState()
	if err != nil {
		writeJSON(w, 500, errorResponse{"failed to load network settings"})
		return
	}
	draft := activityDraft{Scope: request.Scope, Action: request.Action, Revision: state.Revision}
	if request.Action == "disable" {
		if request.Scope != "network" || entry.Scope != "network" || a.network == nil {
			writeJSON(w, 400, errorResponse{"only a verified network source entry can be disabled here"})
			return
		}
		ref := blocklist.SourceEntry{Source: request.Source, Text: request.Text}
		found := false
		for _, source := range entry.Sources {
			if source == ref {
				found = true
			}
		}
		verified := a.network.verifiedNetworkEntry(state.Revision, ref)
		if strings.HasPrefix(ref.Source, "custom:") {
			snapshot := a.network.networkSnapshot.Load()
			if snapshot != nil && snapshot.revision == state.Revision && snapshot.rules.ContainsSourceEntry(ref) {
				for _, rule := range state.Rules {
					if ref.Source == "custom:"+rule.ID && rule.Enabled {
						draft.CustomRuleID = rule.ID
						verified = true
						break
					}
				}
			}
		}
		if !found || !verified {
			writeJSON(w, 409, errorResponse{"source entry changed or is unavailable"})
			return
		}
		draft.Source = ref.Source
		draft.Rule = ref.Text
		draft.Effect = "Disables every identical entry in this source for the network. Another source or personal rule may still apply. Review before saving."
		if draft.CustomRuleID != "" {
			draft.Effect = "Pauses this custom network rule. Other list entries and personal rules may still apply. Review before saving."
		}
		writeJSON(w, 200, draft)
		return
	}
	if request.Action != "block" && request.Action != "allow" {
		writeJSON(w, 400, errorResponse{"choose allow, block or disable"})
		return
	}
	if entry.URL != "" {
		u, err := url.Parse(entry.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			writeJSON(w, 400, errorResponse{"activity URL cannot produce a rule"})
			return
		}
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		pattern := regexp.QuoteMeta(u.String())
		pattern = strings.ReplaceAll(strings.ReplaceAll(pattern, "%7C", `(?:%7[Cc]|\|)`), "%7c", `(?:%7[Cc]|\|)`)
		draft.Rule = "/^" + pattern + `(?:\?.*)?$/` + "$match-case"
		draft.Effect = fmt.Sprintf("Matches this exact URL path on %s with any query values. Query values and credentials are omitted; all requests to this path can be affected. Review before saving.", u.Host)
	} else {
		u, err := url.Parse("https://" + entry.Host)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Host != entry.Host || u.Path != "" || strings.ContainsAny(entry.Host, "^$|*\\\r\n") {
			writeJSON(w, 400, errorResponse{"activity host cannot produce a rule"})
			return
		}
		draft.Rule = "||" + u.Hostname() + "^"
		draft.Effect = "Matches the whole host and its subdomains, including every path. No URL path was available. Review before saving."
	}
	if request.Action == "block" && request.Feed == "allowed-hosts" {
		draft.Effect = "Host-wide block: matches this hostname and its subdomains on every URL path, including HTTPS CONNECT/SNI and DNS-only devices. No path, query or client information was collected. Review these broader consequences before saving."
	}
	if request.Action == "allow" {
		if entry.URL != "" && decisionRulesForDraft(entry.Rule).IsHostBlocked(entry.Host) {
			draft.Effect += " This path exception does not remove host-level CONNECT/SNI/DNS blocks. Other connections may remain blocked; a host-wide exception has broader effects and requires separate review."
		}
		draft.Rule = "@@" + draft.Rule
		rs := decisionRulesForDraft(draft.Rule)
		draft.Passthrough = rs.MatchesExceptionHost(entry.Host)
		if draft.Passthrough {
			draft.Effect += " This exception bypasses HTTPS decryption for the matching host on new connections, so URL filtering and page edits cannot run inside those tunnels."
		}
	} else if entry.Type == ActivityPassthrough || entry.Type == ActivityAutoPassthrough {
		draft.Effect += " This traffic currently bypasses decryption. A path rule cannot filter an encrypted tunnel; review the passthrough setting first."
	}
	if request.Scope == "network" {
		draft.Effect += " Applies to all devices, subject to personal precedence."
	} else {
		draft.Effect += " Applies only to your personal settings."
	}
	writeJSON(w, 200, draft)
}

func decisionRulesForDraft(line string) *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	rs.AddLine(line)
	return rs
}
