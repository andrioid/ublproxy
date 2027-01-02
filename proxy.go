package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/ca"
	"ublproxy/internal/store"
)

type proxyHandler struct {
	allowedHosts *AllowedHostLog
	certs        *ca.Cache
	caCertPEM    []byte
	transport    *http.Transport
	store        *store.Store
	api          *apiHandler
	sessions     *sessionMap

	transparent bool // Setup presentation only; never alters filtering.

	portalOrigin string
	httpOrigin   string
	// portalIPs are the server's own addresses, which can also reach the
	// setup page (see isSetupOrigin).
	portalIPs []net.IP

	// activityLog records recent proxy events for the activity feed.
	activityLog *ActivityLog

	// handshakeTracker detects clients that reject our certificate for a
	// host (e.g. cert pinning) and auto-switches them to passthrough.
	handshakeTracker *handshakeTracker

	// baselineRules preserves the seed baseline for handlers without a shared
	// network snapshot. Production rebuilds publish the snapshot atomically.
	baselineRules atomic.Pointer[blocklist.RuleSet]

	// userRules caches per-user RuleSets keyed by credential ID. Each
	// user's RuleSet contains their custom rules and subscription lists.
	// Loaded lazily on first proxied request for that user.
	userRules sync.Map // credential ID -> *blocklist.RuleSet

	// Guard cache publication and invalidation together. Never hold this lock
	// while loading rules: a slow subscription must not delay other users.
	userRulesMu         sync.Mutex
	userRulesVersions   map[string]uint64
	userRulesRetryAfter map[string]time.Time

	// blocklistSources are the static blocklist file paths/URLs loaded at
	// startup (from CLI --blocklist flags).
	blocklistSources []string

	// Network builders publish only their current complete generation.
	networkMu         sync.Mutex
	networkGeneration uint64
	networkBuilds     sync.WaitGroup
	networkSnapshot   atomic.Pointer[networkSnapshot]
	networkClient     *http.Client
}

func newProxyHandler(certs *ca.Cache, caCertPEM []byte) *proxyHandler {
	return &proxyHandler{
		allowedHosts: NewAllowedHostLog(200),
		certs:        certs,
		caCertPEM:    caCertPEM,
		transport: &http.Transport{
			// INT-02: preserve the client header, including its absence, and wire body.
			DisableCompression: true,
			// INT-03: negotiate HTTP/2 even with custom dialers or TLS roots.
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}

// getBaselineRules returns the baseline RuleSet, or nil if none is loaded.
func (p *proxyHandler) getBaselineRules() *blocklist.RuleSet {
	if snapshot := p.networkSnapshot.Load(); snapshot != nil {
		return snapshot.rules
	}
	return p.baselineRules.Load()
}

// getUserRules returns the cached per-user RuleSet for the given credential,
// loading it lazily from the database on first access. Returns nil if the
// user has no custom rules or subscriptions, or if the store is unavailable.
func (p *proxyHandler) getUserRules(credentialID string) *blocklist.RuleSet {
	if credentialID == "" {
		return nil
	}

	for {
		p.userRulesMu.Lock()
		if cached, ok := p.userRules.Load(credentialID); ok {
			retry, pending := p.userRulesRetryAfter[credentialID]
			if !pending || time.Now().Before(retry) {
				p.userRulesMu.Unlock()
				return cached.(*blocklist.RuleSet)
			}
			// Let concurrent requests use the partial snapshot during retry.
			p.userRulesRetryAfter[credentialID] = time.Now().Add(time.Minute)
		}
		version := p.userRulesVersions[credentialID]
		p.userRulesMu.Unlock()

		if p.store == nil {
			return nil
		}
		rs, retry := p.loadUserRules(credentialID)

		p.userRulesMu.Lock()
		if p.userRulesVersions[credentialID] == version {
			// A concurrent load may already have published a complete result.
			if cached, ok := p.userRules.Load(credentialID); ok {
				if _, pending := p.userRulesRetryAfter[credentialID]; !pending {
					p.userRulesMu.Unlock()
					return cached.(*blocklist.RuleSet)
				}
			}
			if retry {
				if p.userRulesRetryAfter == nil {
					p.userRulesRetryAfter = make(map[string]time.Time)
				}
				p.userRulesRetryAfter[credentialID] = time.Now().Add(time.Minute)
			} else {
				delete(p.userRulesRetryAfter, credentialID)
			}
			p.userRules.Store(credentialID, rs)
			p.userRulesMu.Unlock()
			return rs
		}
		p.userRulesMu.Unlock()
		// A mutation completed during this load. Retry its current state rather
		// than publishing the old snapshot after the invalidation (RULE-05).
	}
}

// loadUserRules builds a RuleSet from a user's DB rules and subscriptions.
// The second result requests a retry after a transient load failure.
func (p *proxyHandler) loadUserRules(credentialID string) (*blocklist.RuleSet, bool) {
	complete := true
	rs := blocklist.NewRuleSet()
	rs.OnWarning = func(msg string) {
		slog.Warn("filter parse", "user", shortUserID(credentialID), "msg", msg)
	}

	subURLs, err := p.store.ListEnabledSubscriptionURLs(credentialID)
	if err != nil {
		complete = false
		slog.Warn("user-rules: failed to load subscriptions", "user", shortUserID(credentialID), "err", err)
	} else {
		for _, url := range subURLs {
			if err := p.loadBlocklistSource(rs, url); err != nil {
				complete = false
				slog.Warn("user-rules: failed to load subscription", "url", url, "err", err)
			}
		}
	}

	dbRules, err := p.store.ListEnabledRules(credentialID)
	if err != nil {
		complete = false
		slog.Warn("user-rules: failed to load rules", "user", shortUserID(credentialID), "err", err)
	} else {
		for _, r := range dbRules {
			// RULE-01: a rule saved with a site applies only there. A stored
			// rule whose site can't be applied is skipped, not widened to
			// every site, except network exceptions, which load unchanged so
			// a host they exempt from decryption stays exempt (RULE-06).
			line, err := blocklist.ScopeRule(r.Rule, r.Domain)
			if errors.Is(err, blocklist.ErrExceptionScope) {
				line, err = r.Rule, nil
			}
			if err != nil {
				slog.Warn("user-rules: skipping rule", "user", shortUserID(credentialID), "rule_id", r.ID, "err", err)
				continue
			}
			rs.AddLine(line)
		}
	}

	// RULE-13: an unavailable personal list may contain an exception.
	// Leave the switch inactive until all its exceptions can be read.
	enabled, err := p.store.TrackingCleanup(credentialID)
	if err != nil {
		slog.Warn("user-rules: failed to load tracking cleanup", "user", shortUserID(credentialID), "err", err)
	}
	rs.TrackingCleanup = err == nil && enabled && complete
	// Derived before the rule set is published (see getUserRules).
	prepareRuleSet(rs)
	return rs, err != nil || (enabled && !complete)
}

// invalidateUserRules evicts the cached RuleSet for a user so it will be
// reloaded from the database on the next proxied request.
func (p *proxyHandler) invalidateUserRules(credentialID string) {
	p.userRulesMu.Lock()
	defer p.userRulesMu.Unlock()
	if p.userRulesVersions == nil {
		p.userRulesVersions = make(map[string]uint64)
	}
	p.userRulesVersions[credentialID]++
	delete(p.userRulesRetryAfter, credentialID)
	p.userRules.Delete(credentialID)
}

// credentialForIP returns the credential ID for the authenticated session
// on the given client IP, or empty string if not authenticated.
func (p *proxyHandler) credentialForIP(clientIP string) string {
	if p.sessions == nil {
		return ""
	}
	entry := p.sessions.Get(clientIP)
	if entry == nil {
		return ""
	}
	return entry.CredentialID
}

// shouldBlock checks whether a URL should be blocked, applying layered
// evaluation: user exceptions override baseline blocks, then user blocks
// are checked, then baseline blocks.
func (p *proxyHandler) shouldBlock(clientIP, url string, ctx blocklist.MatchContext) bool {
	_, blocked := p.blockingRule(clientIP, url, ctx)
	return blocked
}

// blockingRule is like shouldBlock but also returns the filter that caused
// the block, for logs and the Activity feed.
func (p *proxyHandler) blockingRule(clientIP, url string, ctx blocklist.MatchContext) (string, bool) {
	decision, ok := p.blockingDecision(clientIP, url, ctx)
	return decision.Text, ok
}

func (p *proxyHandler) blockingDecision(clientIP, url string, ctx blocklist.MatchContext) (ruleDecision, bool) {
	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)

	// User exception overrides baseline block
	if userRS != nil && userRS.MatchesException(url, ctx) {
		return ruleDecision{}, false
	}

	// User-specific block
	if rule, ok := userRS.MatchBlockingRule(url, ctx); ok {
		return personalDecision(rule), true
	}

	// Baseline block
	rule, ok := baseline.MatchBlockingRule(url, ctx)
	return networkDecision(baseline, rule), ok
}

// matchRedirect checks whether a blocked URL has a $redirect or $redirect-rule
// directive that provides a neutered resource. Returns the resource name and true
// if found. The caller should serve the resource instead of 204 No Content.
func (p *proxyHandler) matchRedirect(clientIP, rawURL string, ctx blocklist.MatchContext) (string, bool) {
	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)

	// Check user rules first (higher priority)
	if userRS != nil {
		if name, ok := userRS.MatchRedirect(rawURL, ctx); ok {
			return name, true
		}
	}
	if baseline != nil {
		if name, ok := baseline.MatchRedirect(rawURL, ctx); ok {
			return name, true
		}
	}
	return "", false
}

// serveRedirectResource writes a neutered resource response. Returns true if
// the resource was found and served, false if the resource name is unknown.
func serveRedirectResource(w http.ResponseWriter, resourceName string) bool {
	res, ok := blocklist.LookupRedirectResource(resourceName)
	if !ok {
		return false
	}
	if res.ContentType != "" {
		w.Header().Set("Content-Type", res.ContentType)
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(res.Body)))
	w.WriteHeader(http.StatusOK)
	w.Write(res.Body)
	return true
}

// applyRemoveParams strips URL query parameters matched by $removeparam rules.
// Returns the original URL if no parameters were stripped.
func (p *proxyHandler) applyRemoveParams(clientIP, rawURL string, ctx blocklist.MatchContext) string {
	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)

	return baseline.ApplyRemoveParamsWithOverrides(rawURL, ctx, userRS)
}

// shouldBlockByHeader checks whether a response should be blocked based on
// $header= rules matching the response headers.
func (p *proxyHandler) shouldBlockByHeader(clientIP, rawURL string, ctx blocklist.MatchContext, respHeaders http.Header) bool {
	_, blocked := p.headerBlockingRule(clientIP, rawURL, ctx, respHeaders)
	return blocked
}

// headerBlockingRule applies personal exceptions to matching filters in either layer.
// Neither RuleSet is modified: other users and guests retain baseline filtering.
func (p *proxyHandler) headerBlockingRule(clientIP, rawURL string, ctx blocklist.MatchContext, respHeaders http.Header) (string, bool) {
	decision, ok := p.headerBlockingDecision(clientIP, rawURL, ctx, respHeaders)
	return decision.Text, ok
}

func (p *proxyHandler) headerBlockingDecision(clientIP, rawURL string, ctx blocklist.MatchContext, respHeaders http.Header) (ruleDecision, bool) {
	baseline := p.getBaselineRules()
	userRS := p.getUserRules(p.credentialForIP(clientIP))
	if rule, ok := userRS.MatchHeaderBlockingRule(rawURL, ctx, respHeaders); ok {
		return personalDecision(rule), true
	}
	rule, ok := baseline.MatchHeaderBlockingRuleWithExceptions(rawURL, ctx, respHeaders, userRS)
	return networkDecision(baseline, rule), ok
}

// modifierPolicies are the $csp and $permissions values the rules add to one
// response. The site's own policies are kept beside them.
type modifierPolicies struct{ csp, permissions []string }

func (m modifierPolicies) any() bool { return len(m.csp)+len(m.permissions) > 0 }

// modifierPoliciesFor collects $csp and $permissions values from the
// baseline and the client's own rules.
func (p *proxyHandler) modifierPoliciesFor(clientIP, rawURL string, ctx blocklist.MatchContext) modifierPolicies {
	baseline := p.getBaselineRules()
	userRS := p.getUserRules(p.credentialForIP(clientIP))
	var m modifierPolicies
	for _, rs := range []*blocklist.RuleSet{baseline, userRS} {
		if rs != nil {
			m.csp = append(m.csp, rs.ApplyCSPHeaders(rawURL, ctx)...)
			m.permissions = append(m.permissions, rs.ApplyPermissionsHeaders(rawURL, ctx)...)
		}
	}
	return m
}

// applyTo adds the policies to a full response. It also removes the
// response's validators: a browser holding this modified copy must not be
// able to revalidate it with the origin, which would keep the added policy
// in use after the rule changes or is removed. Never call it on a 304, whose
// header replaces the stored one (RFC 9111 section 4.3.4) and would put
// proxy-only values in place of the site's own policies.
// Validators the origin declared as trailers leave the declaration here,
// before the header is forwarded; the caller must call dropValidators on
// the trailers again after the body, when their values (and any the origin
// did not declare) arrive. It reports whether it changed the response.
func (m modifierPolicies) applyTo(resp *http.Response) bool {
	if !m.any() {
		return false
	}
	for _, v := range m.csp {
		resp.Header.Add("Content-Security-Policy", v)
	}
	if !addPermissionsPolicy(resp.Header, m.permissions) && len(m.csp) == 0 {
		return false
	}
	dropValidators(resp.Header)
	dropValidators(resp.Trailer)
	return true
}

func dropValidators(h http.Header) {
	h.Del("ETag")
	h.Del("Last-Modified")
}

// applyModifierHeaders injects $csp and $permissions values into a full
// response (see modifierPolicies.applyTo).
func (p *proxyHandler) applyModifierHeaders(resp *http.Response, clientIP, rawURL string, ctx blocklist.MatchContext) {
	p.modifierPoliciesFor(clientIP, rawURL, ctx).applyTo(resp)
}

// isHostExcepted checks whether a host has an active @@ exception rule.
// Used at CONNECT time to decide between MITM and passthrough tunneling.
func (p *proxyHandler) isHostExcepted(clientIP, host string) bool {
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)
	if userRS != nil && userRS.MatchesExceptionHost(host) {
		return true
	}

	baseline := p.getBaselineRules()
	if baseline != nil && baseline.MatchesExceptionHost(host) {
		return true
	}

	return false
}

// shouldBlockHost checks whether a host should be blocked at the CONNECT
// level, applying layered evaluation like shouldBlock.
func (p *proxyHandler) shouldBlockHost(clientIP, host string) bool {
	_, blocked := p.hostBlockingRule(clientIP, host)
	return blocked
}

// hostBlockingRule preserves host-level precedence and returns the matching
// entry (which may be a parent domain), rather than fabricating a filter.
func (p *proxyHandler) hostBlockingRule(clientIP, host string) (string, bool) {
	decision, ok := p.hostBlockingDecision(clientIP, host)
	return decision.Text, ok
}

func (p *proxyHandler) hostBlockingDecision(clientIP, host string) (ruleDecision, bool) {
	baseline := p.getBaselineRules()
	userRS := p.getUserRules(p.credentialForIP(clientIP))
	if userRS.MatchesExceptionHost(host) {
		return ruleDecision{}, false
	}
	if rule, ok := userRS.MatchHostBlockingRule(host); ok {
		return personalDecision(rule), true
	}
	rule, ok := baseline.MatchHostBlockingRule(host)
	return networkDecision(baseline, rule), ok
}

// blocklistCacheTTL is how long a cached blocklist download is considered
// fresh. Stale entries are re-downloaded on next reload.
const blocklistCacheTTL = 24 * time.Hour

// reloadBaseline rebuilds the baseline RuleSet from --blocklist sources
// (static files/URLs). Default subscriptions are per-user (provisioned on
// auth) and loaded via getUserRules, not included here.
func (p *proxyHandler) reloadBaseline() { p.rebuildNetwork(false) }

func (p *proxyHandler) rebuildNetwork(cacheOnly bool) {
	p.networkMu.Lock()
	p.networkGeneration++
	generation := p.networkGeneration
	p.networkMu.Unlock()
	p.buildNetwork(generation, cacheOnly)
}

// loadBlocklistSource loads a blocklist from a file path or URL into the
// RuleSet. Remote URLs are cached in the database with a 24-hour TTL.
func (p *proxyHandler) loadBlocklistSource(rs *blocklist.RuleSet, src string) error {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return rs.LoadFile(src)
	}
	return p.loadBlocklistURL(rs, src)
}

// loadBlocklistURL loads a remote blocklist, using the DB cache when
// available and fresh. Downloads and caches when stale or missing.
func (p *proxyHandler) loadBlocklistURL(rs *blocklist.RuleSet, url string) error {
	// Try cache first
	var cached *store.CachedBlocklist
	if p.store != nil {
		var err error
		cached, err = p.store.GetCachedBlocklist(url)
		if err == nil && cached != nil && time.Since(cached.FetchedAt) < blocklistCacheTTL {
			if err := loadBlocklistContent(rs, cached.Content); err == nil {
				return nil
			}
			// An older version may have cached an unreadable list. Try repairing
			// it without applying any of its partial rules.
		}
	}

	// Download fresh
	content, err := downloadBlocklist(url)
	if err != nil {
		// Fall back to stale cache if download fails
		if p.store != nil {
			cached, cacheErr := p.store.GetCachedBlocklist(url)
			if cacheErr == nil && cached != nil {
				slog.Warn("reload: using stale cache", "url", url, "err", err)
				return loadBlocklistContent(rs, cached.Content)
			}
		}
		return err
	}

	// Save to cache
	if p.store != nil {
		if saved, cacheErr := p.store.CacheBlocklistDownload(url, content, cached); cacheErr != nil {
			slog.Warn("reload: failed to cache", "url", url, "err", cacheErr)
		} else if !saved {
			// A refresh or another load won while we downloaded. Use that copy
			// rather than returning or caching the older response (RULE-05).
			if current, err := p.store.GetCachedBlocklist(url); err == nil && current != nil {
				content = current.Content
			}
		}
	}

	return loadBlocklistContent(rs, content)
}

// validateBlocklist checks the full input against LoadReader's Scanner limits.
// LoadReader deliberately tolerates unsupported rules, but a read/scan failure
// must reject the entire list before cache replacement or rule application.
func validateBlocklist(content []byte) error {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
	}
	return scanner.Err()
}

func loadBlocklistContent(rs *blocklist.RuleSet, content []byte) error {
	if err := validateBlocklist(content); err != nil {
		return err
	}
	return rs.LoadReader(bytes.NewReader(content))
}

// downloadBlocklist fetches a blocklist URL and returns its raw content.
func downloadBlocklist(url string) ([]byte, error) {
	return downloadBlocklistWithClient(url, &http.Client{Timeout: 5 * time.Second})
}

func downloadBlocklistWithClient(url string, client *http.Client) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", url, resp.StatusCode)
	}
	// Limit to 50MB to prevent memory exhaustion
	body := http.MaxBytesReader(nil, resp.Body, 50<<20)
	var buf strings.Builder
	if _, err := io.Copy(&buf, body); err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	content := []byte(buf.String())
	if err := validateBlocklist(content); err != nil {
		return nil, fmt.Errorf("validate %s: %w", url, err)
	}
	return content, nil
}

// logActivity records a proxy event to the activity log if available.
func (p *proxyHandler) logActivity(entryType, host, url string, rule any, clientIP, credentialID string) {
	if p.activityLog == nil {
		return
	}
	decision := ruleDecision{}
	switch value := rule.(type) {
	case string:
		decision.Text = value
	case ruleDecision:
		decision = value
	}
	p.activityLog.Add(ActivityEntry{
		Type:  entryType,
		Host:  host,
		URL:   url,
		Rule:  decision.Text,
		Scope: decision.Scope, Sources: decision.Sources, Revision: decision.Revision,
		IP:   clientIP,
		User: shortUserID(credentialID),
	})
}

func (p *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	// Direct request to the proxy itself, not a proxy request
	if r.URL.Host == "" {
		p.handlePortal(w, r)
		return
	}
	p.handleHTTP(w, r)
}
