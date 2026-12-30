package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

type networkEdit struct {
	ConfirmBroad  bool                        `json:"confirmBroad"`
	Subscriptions []networkSubscriptionChoice `json:"subscriptions"`
	Revision      *int64                      `json:"revision"`
	Rule          *string                     `json:"rule"`
	Domain        *string                     `json:"domain"`
	Enabled       *bool                       `json:"enabled"`
	URL           string                      `json:"url"`
	Name          string                      `json:"name"`
	Source        string                      `json:"source"`
	Onboarding    string                      `json:"onboarding"`
}

func networkID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func (a *apiHandler) routeNetwork(w http.ResponseWriter, r *http.Request, path string, sess *store.Session) {
	if path == "/network/draft" && r.Method == http.MethodPost {
		a.handleNetworkDraft(w, r, sess)
		return
	}
	if path == "/network/history" && r.Method == http.MethodGet {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		if before < 0 {
			writeJSON(w, 400, errorResponse{"invalid history cursor"})
			return
		}
		history, err := a.store.NetworkHistory(before, 100)
		if err != nil {
			writeJSON(w, 500, errorResponse{"failed to load history"})
			return
		}
		writeJSON(w, 200, history)
		return
	}
	state, err := a.store.NetworkState()
	if err != nil {
		warnNetworkStorage("api_load_settings")
		writeJSON(w, 500, errorResponse{"failed to load network settings"})
		return
	}
	if path == "/network" && r.Method == http.MethodGet {
		response := networkResponse{NetworkState: state}
		if a.network != nil {
			response.Sources, response.AppliedRevision, response.ApplyError = a.network.networkStatus(state)
		}
		first, _ := a.store.IsFirstCredential(sess.CredentialID)
		response.OfferSubscriptions = first && (state.Onboarding == "pending" || state.Onboarding == "deferred")
		writeJSON(w, 200, response)
		return
	}
	if path == "/network/entries" && r.Method == http.MethodGet {
		if a.network == nil {
			writeJSON(w, 503, errorResponse{"network filtering unavailable"})
			return
		}
		snapshot := a.network.networkSnapshot.Load()
		if snapshot == nil || snapshot.revision != state.Revision {
			writeJSON(w, 409, errorResponse{"network snapshot pending; reload before browsing entries"})
			return
		}
		source, query, after := r.URL.Query().Get("source"), strings.ToLower(r.URL.Query().Get("query")), r.URL.Query().Get("after")
		if strings.HasPrefix(source, "custom:") {
			writeJSON(w, 400, errorResponse{"edit custom rules through network rules"})
			return
		}
		type entryResponse struct {
			blocklist.SourceEntry
			Disabled bool `json:"disabled"`
		}
		entries := []entryResponse{}
		for _, entry := range snapshot.rules.AllSourceEntries() {
			if entry.Source != source || entry.Text <= after || !strings.Contains(strings.ToLower(entry.Text), query) {
				continue
			}
			disabled := false
			for _, e := range state.Exclusions {
				if e.Source == entry.Source && e.Rule == entry.Text {
					disabled = true
					break
				}
			}
			entries = append(entries, entryResponse{SourceEntry: entry, Disabled: disabled})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Text < entries[j].Text })
		next := ""
		if len(entries) > 100 {
			entries = entries[:100]
			next = entries[99].Text
		}
		writeJSON(w, 200, struct {
			Entries []entryResponse `json:"entries"`
			Next    string          `json:"next"`
		}{entries, next})
		return
	}
	if path == "/network/subscriptions/refresh" && r.Method == http.MethodPost {
		a.handleNetworkRefresh(w, r, sess, state)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		http.NotFound(w, r)
		return
	}
	var edit networkEdit
	if err := readJSON(w, r, &edit); err != nil || edit.Revision == nil {
		writeJSON(w, 400, errorResponse{"revision and valid request body required"})
		return
	}
	if *edit.Revision != state.Revision {
		writeJSON(w, 409, errorResponse{store.ErrNetworkConflict.Error()})
		return
	}
	action := ""
	status := 200
	switch {
	case path == "/network/rules" && r.Method == http.MethodPost:
		if edit.Rule == nil {
			writeJSON(w, 400, errorResponse{"rule required"})
			return
		}
		rule := store.NetworkRule{ID: networkID(), Rule: *edit.Rule, Enabled: true}
		if edit.Domain != nil {
			rule.Domain = *edit.Domain
		}
		if edit.Enabled != nil {
			rule.Enabled = *edit.Enabled
		}
		if !checkNetworkRule(w, rule, edit.ConfirmBroad) {
			return
		}
		state.Rules = append(state.Rules, rule)
		action = "rule.create"
		status = 201
	case strings.HasPrefix(path, "/network/rules/") && (r.Method == http.MethodPatch || r.Method == http.MethodDelete):
		id := strings.TrimPrefix(path, "/network/rules/")
		index := -1
		for i, rule := range state.Rules {
			if rule.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			writeJSON(w, 404, errorResponse{"rule not found"})
			return
		}
		if r.Method == http.MethodDelete {
			state.Rules = append(state.Rules[:index], state.Rules[index+1:]...)
			action = "rule.delete"
		} else {
			rule := &state.Rules[index]
			if edit.Rule != nil {
				rule.Rule = *edit.Rule
			}
			if edit.Domain != nil {
				rule.Domain = *edit.Domain
			}
			if edit.Enabled != nil {
				rule.Enabled = *edit.Enabled
			}
			if !checkNetworkRule(w, *rule, edit.ConfirmBroad) {
				return
			}
			action = "rule.edit"
		}
	case path == "/network/subscriptions/batch" && r.Method == http.MethodPost:
		if len(edit.Subscriptions) == 0 {
			writeJSON(w, 400, errorResponse{"choose at least one list"})
			return
		}
		if err := appendNetworkChoices(&state, edit.Subscriptions); err != nil {
			writeJSON(w, 400, errorResponse{err.Error()})
			return
		}
		action = "subscriptions.create"
	case path == "/network/subscriptions" && r.Method == http.MethodPost:
		if err := validateNetworkURL(edit.URL); err != nil {
			writeJSON(w, 400, errorResponse{err.Error()})
			return
		}
		for _, sub := range state.Subscriptions {
			if sub.URL == edit.URL {
				writeJSON(w, 409, errorResponse{"subscription already exists"})
				return
			}
		}
		sub := store.NetworkSubscription{ID: networkID(), URL: edit.URL, Name: edit.Name, Enabled: true}
		if edit.Enabled != nil {
			sub.Enabled = *edit.Enabled
		}
		state.Subscriptions = append(state.Subscriptions, sub)
		action = "subscription.create"
		status = 201
	case strings.HasPrefix(path, "/network/subscriptions/") && (r.Method == http.MethodPatch || r.Method == http.MethodDelete):
		id := strings.TrimPrefix(path, "/network/subscriptions/")
		index := -1
		for i, sub := range state.Subscriptions {
			if sub.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			writeJSON(w, 404, errorResponse{"subscription not found"})
			return
		}
		if r.Method == http.MethodDelete {
			state.Subscriptions = append(state.Subscriptions[:index], state.Subscriptions[index+1:]...)
			action = "subscription.delete"
		} else {
			if edit.Enabled == nil {
				writeJSON(w, 400, errorResponse{"enabled required"})
				return
			}
			state.Subscriptions[index].Enabled = *edit.Enabled
			action = "subscription.edit"
		}
	case path == "/network/exclusions" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		if edit.Rule == nil || edit.Source == "" {
			writeJSON(w, 400, errorResponse{"source and original rule required"})
			return
		}
		entry := blocklist.SourceEntry{Source: edit.Source, Text: strings.TrimSpace(*edit.Rule)}
		if r.Method == http.MethodPost {
			if a.network == nil || !a.network.verifiedNetworkEntry(state.Revision, entry) {
				writeJSON(w, 409, errorResponse{"source entry changed or is unavailable; reload before disabling"})
				return
			}
			for _, e := range state.Exclusions {
				if e.Source == entry.Source && e.Rule == entry.Text {
					writeJSON(w, 409, errorResponse{"entry already disabled"})
					return
				}
			}
			state.Exclusions = append(state.Exclusions, store.NetworkExclusion{Source: entry.Source, Rule: entry.Text})
			action = "entry.disable"
		} else {
			found := false
			for i, e := range state.Exclusions {
				if e.Source == entry.Source && e.Rule == entry.Text {
					state.Exclusions = append(state.Exclusions[:i], state.Exclusions[i+1:]...)
					found = true
					break
				}
			}
			if !found {
				writeJSON(w, 404, errorResponse{"disabled entry not found"})
				return
			}
			action = "entry.enable"
		}
	case path == "/network/onboarding" && r.Method == http.MethodPatch:
		first, err := a.store.IsFirstCredential(sess.CredentialID)
		if err != nil || !first || state.Onboarding == "unavailable" {
			writeJSON(w, 403, errorResponse{"first-run offer unavailable"})
			return
		}
		if state.Onboarding != "pending" && state.Onboarding != "deferred" {
			writeJSON(w, 409, errorResponse{"first-run selection is already answered"})
			return
		}
		if edit.Onboarding != "skipped" && edit.Onboarding != "deferred" && edit.Onboarding != "complete" {
			writeJSON(w, 400, errorResponse{"choose skipped, deferred or complete"})
			return
		}
		if len(edit.Subscriptions) > 0 && edit.Onboarding != "complete" {
			writeJSON(w, 400, errorResponse{"subscription selection requires completion"})
			return
		}
		if err := appendNetworkChoices(&state, edit.Subscriptions); err != nil {
			writeJSON(w, 400, errorResponse{err.Error()})
			return
		}
		state.Onboarding = edit.Onboarding
		action = "onboarding." + edit.Onboarding
	default:
		http.NotFound(w, r)
		return
	}
	if a.network != nil {
		state.Exclusions = a.network.retainNetworkExclusions(state)
	}
	if err := a.store.SaveNetworkState(sess.CredentialID, *edit.Revision, state, action); err != nil {
		if errors.Is(err, store.ErrNetworkConflict) {
			writeJSON(w, 409, errorResponse{err.Error()})
			return
		}
		warnNetworkStorage("save_change")
		writeJSON(w, 500, errorResponse{"settings and history could not be saved"})
		return
	}
	state.Revision++
	if a.network != nil {
		a.network.invalidateNetwork()
	}
	writeJSON(w, status, state)
}

func validateNetworkRule(rule store.NetworkRule) error {
	if strings.TrimSpace(rule.Rule) == "" || strings.ContainsAny(rule.Rule, "\r\n") {
		return errors.New("one nonempty rule required")
	}
	if err := blocklist.ValidateElementHidingRule(rule.Rule); err != nil {
		return err
	}
	line, err := blocklist.ScopeRule(rule.Rule, rule.Domain)
	if err != nil {
		return err
	}
	_, err = blocklist.ValidateEntry(line)
	return err
}

type networkSubscriptionChoice struct {
	URL  string `json:"url"`
	Name string `json:"name"`
}

func appendNetworkChoices(state *store.NetworkState, choices []networkSubscriptionChoice) error {
	seen := map[string]bool{}
	for _, sub := range state.Subscriptions {
		seen[sub.URL] = true
	}
	for _, choice := range choices {
		if err := validateNetworkURL(choice.URL); err != nil {
			return err
		}
		if seen[choice.URL] {
			return errors.New("selected subscription already exists")
		}
		seen[choice.URL] = true
	}
	for _, choice := range choices {
		state.Subscriptions = append(state.Subscriptions, store.NetworkSubscription{ID: networkID(), URL: choice.URL, Name: choice.Name, Enabled: true})
	}
	return nil
}
func checkNetworkRule(w http.ResponseWriter, rule store.NetworkRule, confirmed bool) bool {
	if err := validateNetworkRule(rule); err != nil {
		writeJSON(w, 400, errorResponse{err.Error()})
		return false
	}
	line, _ := blocklist.ScopeRule(rule.Rule, rule.Domain)
	broad, _ := blocklist.ValidateEntry(line)
	if broad && rule.Enabled && !confirmed {
		effect := "May match every request within at least one protocol in its declared scope. Blocking can break access for every affected device; exceptions can broadly bypass filtering and HTTPS inspection. Review exact text and scope before explicitly confirming."
		if blocklist.IsWholePageHiding(line) {
			effect = "Can hide entire pages or all elements on every matched site, leaving pages blank and controls unusable. Review exact text and site scope before explicitly confirming."
		}
		writeJSON(w, 422, struct {
			Error                     string `json:"error"`
			RequiresBroadConfirmation bool   `json:"requiresBroadConfirmation"`
			Effect                    string `json:"effect"`
		}{"explicit confirmation required for a broad network rule", true, effect})
		return false
	}
	return true
}
