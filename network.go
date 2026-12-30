package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

type networkSource struct {
	Reference      string                       `json:"reference"`
	Source         string                       `json:"source"`
	Origin         string                       `json:"origin"`
	SubscriptionID string                       `json:"subscriptionId,omitempty"`
	Enabled        bool                         `json:"enabled"`
	Status         string                       `json:"status"`
	Error          string                       `json:"error,omitempty"`
	FetchedAt      string                       `json:"fetchedAt,omitempty"`
	Missing        []string                     `json:"missing,omitempty"`
	LastRefresh    *store.NetworkRefreshOutcome `json:"lastRefresh,omitempty"`
}

type networkResponse struct {
	store.NetworkState
	Sources            []networkSource `json:"sources"`
	AppliedRevision    int64           `json:"appliedRevision"`
	ApplyError         string          `json:"applyError,omitempty"`
	OfferSubscriptions bool            `json:"offerSubscriptions"`
}

type networkSnapshot struct {
	rules      *blocklist.RuleSet
	revision   int64
	generation uint64
	sources    []networkSource
	// Complete source copies allow reconfiguration even when a local file or a
	// remote list disappears. They never enter administrative history or the API.
	content map[string][]byte
}

func remoteSource(source string) bool {
	return strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://")
}

func (p *proxyHandler) networkSources(state store.NetworkState) []networkSource {
	result := []networkSource{}
	seen := map[string]bool{}
	for _, source := range p.blocklistSources {
		if !seen[source] {
			result = append(result, networkSource{Reference: networkSourceReference(source), Source: source, Origin: "deployment", Enabled: true})
			seen[source] = true
		}
	}
	for _, sub := range state.Subscriptions {
		result = append(result, networkSource{Reference: networkSourceReference(sub.URL), Source: sub.URL, Origin: "portal", SubscriptionID: sub.ID, Enabled: sub.Enabled})
	}
	return result
}

func (p *proxyHandler) retainNetworkExclusions(state store.NetworkState) []store.NetworkExclusion {
	sources := map[string]bool{}
	for _, src := range p.networkSources(state) {
		sources[src.Source] = true
	}
	result := []store.NetworkExclusion{}
	for _, e := range state.Exclusions {
		if sources[e.Source] {
			result = append(result, e)
		}
	}
	return result
}

// invalidateNetwork never holds traffic while downloading. Each filtering decision
// uses a complete immutable snapshot; status identifies the saved and applied revisions.
func (p *proxyHandler) invalidateNetwork() {
	p.networkMu.Lock()
	p.networkGeneration++
	generation := p.networkGeneration
	p.networkMu.Unlock()
	p.networkBuilds.Add(1)
	go func() { defer p.networkBuilds.Done(); p.buildNetwork(generation, false) }()
}

func (p *proxyHandler) buildNetwork(generation uint64, cacheOnly bool) {
	state := store.NetworkState{}
	if p.store != nil {
		var err error
		state, err = p.store.NetworkState()
		if err != nil {
			warnNetworkStorage("load_settings")
			return
		} // A database failure must not publish an empty baseline.
		retained := p.retainNetworkExclusions(state)
		if len(retained) != len(state.Exclusions) {
			state.Exclusions = retained
			if err := p.store.SaveNetworkState("deployment", state.Revision, state, "sources.reconcile"); err != nil {
				warnNetworkStorage("reconcile_sources")
				return
			}
			state.Revision++
		}
	}
	snapshot := &networkSnapshot{rules: blocklist.NewRuleSet(), revision: state.Revision, generation: generation, content: map[string][]byte{}, sources: p.networkSources(state)}
	snapshot.rules.SourceRevision = state.Revision
	excluded := func(entry blocklist.SourceEntry) bool {
		for _, e := range state.Exclusions {
			if e.Source == entry.Source && e.Rule == entry.Text {
				return true
			}
		}
		return false
	}
	previous := p.networkSnapshot.Load()
	loaded := map[string]networkSource{}
	for i := range snapshot.sources {
		source := &snapshot.sources[i]
		if !source.Enabled {
			source.Status = "disabled"
			continue
		}
		if old, ok := loaded[source.Source]; ok {
			source.Status = old.Status
			source.Error = old.Error
			source.FetchedAt = old.FetchedAt
			continue
		}
		content, fetched, err := p.networkSourceContent(source.Source, source.Origin == "portal", cacheOnly)
		source.FetchedAt = fetched
		source.Status = "ready"
		if err != nil {
			source.Status = "failed"
			slog.Warn("network source failed", "source_ref", source.Reference, "origin", source.Origin, "reason", "load_failed")
			source.Error = err.Error()
			if content == nil && previous != nil {
				content = previous.content[source.Source]
			}
			if content != nil {
				source.Status = "cached"
			}
		}
		if content != nil {
			if err := validateBlocklist(content); err == nil {
				snapshot.content[source.Source] = content
				_ = snapshot.rules.LoadSource(bytes.NewReader(content), source.Source, excluded)
			} else {
				source.Status = "failed"
				slog.Warn("network source failed", "source_ref", source.Reference, "origin", source.Origin, "reason", "validation_failed")
				source.Error = err.Error()
			}
		}
		loaded[source.Source] = *source
	}
	for _, rule := range state.Rules {
		if !rule.Enabled {
			continue
		}
		line, err := blocklist.ScopeRule(rule.Rule, rule.Domain)
		if err != nil {
			slog.Warn("network custom rule skipped", "rule_id", rule.ID, "reason", "scope_invalid")
			continue
		}
		_ = snapshot.rules.LoadSource(strings.NewReader(line), "custom:"+rule.ID, nil)
	}
	for i := range snapshot.sources {
		src := &snapshot.sources[i]
		for _, e := range state.Exclusions {
			if e.Source == src.Source && snapshot.content[src.Source] != nil && !snapshot.rules.ContainsSourceEntry(blocklist.SourceEntry{Source: e.Source, Text: e.Rule}) {
				src.Missing = append(src.Missing, e.Rule)
			}
		}
	}
	// Derive selector data before publishing, so no response pays for it.
	prepareRuleSet(snapshot.rules)
	p.networkMu.Lock()
	defer p.networkMu.Unlock()
	if p.networkGeneration != generation {
		return
	}
	if p.store != nil {
		current, err := p.store.NetworkState()
		if err != nil {
			warnNetworkStorage("recheck_settings")
			return
		}
		if current.Revision != state.Revision {
			return
		}
	}
	p.networkSnapshot.Store(snapshot)
	slog.Info("baseline loaded", "revision", state.Revision, "sources", len(snapshot.sources), "hostnames", snapshot.rules.HostCount(), "rules", snapshot.rules.RuleCount(), "parse_errors", snapshot.rules.ParseErrors())
}

func (p *proxyHandler) networkSourceContent(source string, publicOnly, cacheOnly bool) ([]byte, string, error) {
	if !remoteSource(source) {
		content, err := os.ReadFile(source)
		if err == nil {
			err = validateBlocklist(content)
		}
		if err != nil {
			return nil, "", err
		}
		return content, "", nil
	}
	// Public subscriptions have a separate cache namespace: an unrestricted
	// personal or deployment download cannot seed their cache after DNS rebinding.
	key := source
	if publicOnly {
		key = "network-public:" + source
	}
	var cached *store.CachedBlocklist
	if p.store != nil {
		var err error
		cached, err = p.store.GetCachedBlocklist(key)
		if err != nil {
			return nil, "", err
		}
		if cached != nil && (cacheOnly || time.Since(cached.FetchedAt) < blocklistCacheTTL) && validateBlocklist(cached.Content) == nil {
			return cached.Content, cached.FetchedAt.UTC().Format(time.RFC3339), nil
		}
	}
	if cacheOnly {
		return nil, "", fmt.Errorf("no usable cached copy")
	}
	content, err := p.downloadNetworkSource(source, publicOnly)
	if err == nil && p.store != nil {
		saved, cacheErr := p.store.CacheBlocklistDownload(key, content, cached)
		if cacheErr != nil {
			err = cacheErr
		} else if !saved {
			current, getErr := p.store.GetCachedBlocklist(key)
			if getErr != nil {
				err = getErr
			} else if current != nil {
				content = current.Content
			}
		}
	}
	if err != nil {
		if cached != nil && validateBlocklist(cached.Content) == nil {
			return cached.Content, cached.FetchedAt.UTC().Format(time.RFC3339), fmt.Errorf("using last good copy: %w", err)
		}
		return nil, "", err
	}
	return content, time.Now().UTC().Format(time.RFC3339), nil
}

func (p *proxyHandler) downloadNetworkSource(source string, publicOnly bool) ([]byte, error) {
	if publicOnly {
		if err := validateNetworkURL(source); err != nil {
			return nil, err
		}
		client := p.networkClient
		if client == nil {
			client = networkListClient(nil, nil)
		}
		return downloadBlocklistWithClient(source, client)
	}
	return downloadBlocklist(source)
}

func (p *proxyHandler) verifiedNetworkEntry(revision int64, entry blocklist.SourceEntry) bool {
	snapshot := p.networkSnapshot.Load()
	if snapshot == nil || snapshot.revision != revision || strings.HasPrefix(entry.Source, "custom:") {
		return false
	}
	return snapshot.rules.ContainsSourceEntry(entry)
}

func (p *proxyHandler) networkStatus(state store.NetworkState) ([]networkSource, int64, string) {
	snapshot := p.networkSnapshot.Load()
	if snapshot == nil {
		return p.withNetworkRefreshStatuses(p.networkSources(state)), -1, "waiting for network rules"
	}
	// Show saved origin/enabled values while a rebuild is pending; never claim an
	// older snapshot has applied a newer edit.
	if snapshot.revision != state.Revision {
		return p.withNetworkRefreshStatuses(p.networkSources(state)), snapshot.revision, "network settings are pending"
	}
	return p.withNetworkRefreshStatuses(snapshot.sources), snapshot.revision, ""
}

func (p *proxyHandler) withNetworkRefreshStatuses(sources []networkSource) []networkSource {
	result := append([]networkSource(nil), sources...)
	if p.store == nil {
		return result
	}
	statuses, err := p.store.NetworkRefreshStatuses()
	if err != nil {
		warnNetworkStorage("refresh_status")
		return result
	}
	for i := range result {
		if outcome, ok := statuses[result[i].Source]; ok {
			result[i].LastRefresh = &outcome
		}
	}
	return result
}

func (a *apiHandler) handleNetworkRefresh(w http.ResponseWriter, r *http.Request, sess *store.Session, state store.NetworkState) {
	if a.network == nil {
		writeJSON(w, 503, errorResponse{"network filtering unavailable"})
		return
	}
	var edit networkEdit
	if err := readJSON(w, r, &edit); err != nil || edit.Revision == nil {
		writeJSON(w, 400, errorResponse{"revision required"})
		return
	}
	if *edit.Revision != state.Revision {
		writeJSON(w, 409, errorResponse{store.ErrNetworkConflict.Error()})
		return
	}
	attempts := []store.NetworkRefreshAttempt{}
	seen := map[string]bool{}
	// Reserve all URL generations before any download, so overlapping batches
	// follow request start order even when their first lists are slow.
	for _, source := range a.network.networkSources(state) {
		if !source.Enabled || !remoteSource(source.Source) || seen[source.Source] {
			continue
		}
		seen[source.Source] = true
		key := source.Source
		if source.Origin == "portal" {
			key = "network-public:" + key
		}
		generation := a.store.BeginBlocklistRefresh(key)
		defer a.store.EndBlocklistRefresh(key, generation)
		attempts = append(attempts, store.NetworkRefreshAttempt{URL: source.Source, Key: key, Generation: generation})
	}
	for i := range attempts {
		attempt := &attempts[i]
		content, err := a.network.downloadNetworkSource(attempt.URL, strings.HasPrefix(attempt.Key, "network-public:"))
		attempt.Content = content
		if err != nil {
			attempt.Error = err.Error()
			cached, cacheErr := a.store.GetCachedBlocklist(attempt.Key)
			attempt.CachedFallback = cacheErr == nil && cached != nil && validateBlocklist(cached.Content) == nil
		}
	}
	outcomes, err := a.store.PublishNetworkRefresh(sess.CredentialID, attempts)
	if err != nil {
		warnNetworkStorage("refresh_commit")
		writeJSON(w, 500, errorResponse{"refresh cache and history could not be saved"})
		return
	}
	result := refreshSubscriptionsResponse{Status: "ok", Results: []refreshSubscriptionResult{}}
	for _, outcome := range outcomes {
		result.Results = append(result.Results, refreshSubscriptionResult{URL: outcome.URL, Status: outcome.Status, Error: outcome.Error, CachedFallback: outcome.CachedFallback})
		switch outcome.Status {
		case "refreshed":
			result.Refreshed++
		case "failed":
			result.Failed++
		case "superseded":
			result.Superseded++
		}
	}
	code := 200
	if result.Failed > 0 {
		result.Status = "partial"
		if result.Refreshed == 0 && result.Superseded == 0 {
			result.Status = "failed"
			code = 502
		}
	} else if result.Superseded > 0 {
		result.Status = "partial"
		if result.Refreshed == 0 {
			result.Status = "superseded"
		}
	}
	a.network.rebuildNetwork(true)
	writeJSON(w, code, result)
}

// Diagnostics identify a source without logging URL credentials, paths, queries,
// rule bodies or storage errors that could contain those values.
func networkSourceReference(source string) string {
	sum := sha256.Sum256([]byte(source))
	return hex.EncodeToString(sum[:6])
}
func warnNetworkStorage(stage string) {
	slog.Warn("network snapshot retained", "stage", stage, "reason", "storage_unavailable")
}
