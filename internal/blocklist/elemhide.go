package blocklist

import (
	"slices"
	"strings"
)

// ElementHiding holds the CSS for hiding ad elements on a specific domain.
// All selectors are combined into a single display:none stylesheet.
type ElementHiding struct {
	CSS               string   // display:none CSS for all selectors (may be empty)
	Selectors         []string // individual CSS selectors before joining
	GenericSelectors  []string // selectors with no domain constraint (##.ad)
	SpecificSelectors []string // selectors with domain constraint (example.com##.ad)
}

// ElementHideRule represents a CSS element hiding rule from an adblock filter.
type ElementHideRule struct {
	Selector       string   // CSS selector (e.g. ".ad-banner")
	IncludeDomains []string // domains where this rule applies (empty = all)
	ExcludeDomains []string // domains where this rule is excluded
	Exception      bool     // true for #@# rules (unhide)
}

// ScriptletRule represents a ##+js() scriptlet injection rule.
type ScriptletRule struct {
	Name           string   // scriptlet name (e.g. "set-constant", "nowebrtc")
	Args           []string // arguments after the name
	IncludeDomains []string // domains where this rule applies (empty = all)
	ExcludeDomains []string // domains where this rule is excluded
	Exception      bool     // true for #@#+js() rules
}

// parseScriptletRule parses a ##+js() or #@#+js() line into a ScriptletRule.
// Returns nil if the line is not a scriptlet injection rule.
func parseScriptletRule(line string) *ScriptletRule {
	var exception bool
	var idx int
	var domainPart string

	if i := strings.Index(line, "#@#+js("); i >= 0 {
		exception = true
		idx = i
		domainPart = line[:idx]
	} else if i := strings.Index(line, "##+js("); i >= 0 {
		idx = i
		domainPart = line[:idx]
	} else {
		return nil
	}

	// Extract the js() content
	var jsStart int
	if exception {
		jsStart = idx + len("#@#+js(")
	} else {
		jsStart = idx + len("##+js(")
	}

	if !strings.HasSuffix(line, ")") {
		return nil
	}
	content := line[jsStart : len(line)-1]

	// Parse name and arguments (comma-separated)
	parts := strings.SplitN(content, ",", -1)
	name := strings.TrimSpace(parts[0])
	if name == "" {
		return nil
	}

	var args []string
	for _, p := range parts[1:] {
		args = append(args, strings.TrimSpace(p))
	}

	rule := &ScriptletRule{
		Name:      name,
		Args:      args,
		Exception: exception,
	}

	if domainPart != "" {
		for _, d := range strings.Split(domainPart, ",") {
			d = strings.TrimSpace(strings.ToLower(d))
			if d == "" {
				continue
			}
			if strings.HasPrefix(d, "~") {
				rule.ExcludeDomains = append(rule.ExcludeDomains, d[1:])
			} else {
				rule.IncludeDomains = append(rule.IncludeDomains, d)
			}
		}
	}

	return rule
}

// appliesTo returns true if this scriptlet rule should be applied
// for the given domain. The domain must already be lowercased.
func (r *ScriptletRule) appliesTo(domain string) bool {
	for _, d := range r.ExcludeDomains {
		if domainMatchesOrIsSubdomain(domain, d) {
			return false
		}
	}

	if len(r.IncludeDomains) > 0 {
		for _, d := range r.IncludeDomains {
			if domainMatchesOrIsSubdomain(domain, d) {
				return true
			}
		}
		return false
	}

	return true
}

// isScriptletLine returns true if the line is a ##+js() or #@#+js() scriptlet rule.
func isScriptletLine(line string) bool {
	return strings.Contains(line, "##+js(") || strings.Contains(line, "#@#+js(")
}

// parseElementHideRule parses a line containing ## or #@# into an
// ElementHideRule. Returns nil if the line is not a valid element hiding rule.
func parseElementHideRule(line string) *ElementHideRule {
	// Scriptlet injection lines (##+js, #@#+js) are handled separately
	if isScriptletLine(line) {
		return nil
	}

	// Try #@# first because the selector can start with an ID.
	if idx := strings.Index(line, "#@#"); idx >= 0 {
		selector := hidingSelector(line[idx+3:])
		if selector == "" {
			return nil
		}
		rule := &ElementHideRule{
			Selector:  selector,
			Exception: true,
		}
		if idx > 0 {
			parseDomainList(line[:idx], rule)
		}
		return rule
	}

	// Extended selectors (#?#, #$#) are not supported
	if strings.Contains(line, "#?#") || strings.Contains(line, "#$#") {
		return nil
	}

	if idx := strings.Index(line, "##"); idx >= 0 {
		selector := hidingSelector(line[idx+2:])
		if selector == "" || validateSelector(selector) != nil {
			return nil
		}
		rule := &ElementHideRule{
			Selector: selector,
		}
		if idx > 0 {
			parseDomainList(line[:idx], rule)
		}
		return rule
	}

	return nil
}

func parseDomainList(domainStr string, rule *ElementHideRule) {
	for _, d := range strings.Split(domainStr, ",") {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "~") {
			rule.ExcludeDomains = append(rule.ExcludeDomains, d[1:])
		} else {
			rule.IncludeDomains = append(rule.IncludeDomains, d)
		}
	}
}

// appliesTo returns true if this element hiding rule should be applied
// for the given domain. The domain must already be lowercased.
func (r *ElementHideRule) appliesTo(domain string) bool {
	for _, d := range r.ExcludeDomains {
		if domainMatchesOrIsSubdomain(domain, d) {
			return false
		}
	}

	if len(r.IncludeDomains) > 0 {
		for _, d := range r.IncludeDomains {
			if domainMatchesOrIsSubdomain(domain, d) {
				return true
			}
		}
		return false
	}

	return true
}

// elemHideIndex provides lookup of element hiding exception rules by
// selector. It is built from rules alone; nothing about looked-up sites is
// kept (see elemHideSites).
type elemHideIndex struct {
	// exceptions maps CSS selector -> list of exception rules for that selector
	exceptions map[string][]*ElementHideRule
}

func newElemHideIndex() *elemHideIndex {
	return &elemHideIndex{
		exceptions: make(map[string][]*ElementHideRule),
	}
}

// addException indexes an element hiding exception rule by its selector.
func (idx *elemHideIndex) addException(rule *ElementHideRule) {
	idx.exceptions[rule.Selector] = append(idx.exceptions[rule.Selector], rule)
}

// isExcepted returns true if the selector is overridden by an exception
// rule for the given domain. The domain must already be lowercased.
func (idx *elemHideIndex) isExcepted(selector, domain string) bool {
	excRules := idx.exceptions[selector]
	for _, exc := range excRules {
		if exc.appliesTo(domain) {
			return true
		}
	}
	return false
}

// siteKeys finds the rules that may apply on a site: by each domain a rule
// includes, or by the label sequence of an entity pattern (google.*). Rules
// with no include (exclude-only ones) may apply anywhere and are checked on
// every lookup. A lookup returns candidates in rule order; appliesTo then
// decides exactly, so the keys only need to find every rule that might
// apply. Built from rules alone, never from looked-up sites.
type siteKeys struct {
	byDomain map[string][]int32
	byEntity map[string][]int32
	anywhere []int32
}

func (k *siteKeys) add(rule *ElementHideRule, pos int32) {
	if len(rule.IncludeDomains) == 0 {
		k.anywhere = append(k.anywhere, pos)
		return
	}
	for _, d := range rule.IncludeDomains {
		if entity, ok := strings.CutSuffix(d, ".*"); ok {
			k.byEntity[entity] = appendOnce(k.byEntity[entity], pos)
		} else {
			k.byDomain[d] = appendOnce(k.byDomain[d], pos)
		}
	}
}

func appendOnce(list []int32, pos int32) []int32 {
	if n := len(list); n > 0 && list[n-1] == pos {
		return list
	}
	return append(list, pos)
}

// candidates returns, in rule order and once each, the rules keyed for
// domain. domain matches target when it is target or ends in "."+target,
// so the targets to look up are domain and each suffix after a dot. It
// matches entity E when it starts with E+"." or contains "."+E+".", so the
// entities are the substrings that start at 0 or after a dot and end
// before a dot (domainMatchesOrIsSubdomain, domainMatchesEntity).
func (k *siteKeys) candidates(domain string) []int32 {
	var lists [][]int32
	if l := k.byDomain[domain]; l != nil {
		lists = append(lists, l)
	}
	for i := 0; i < len(domain); i++ {
		if domain[i] != '.' {
			continue
		}
		if l := k.byDomain[domain[i+1:]]; l != nil {
			lists = append(lists, l)
		}
	}
	if len(k.byEntity) > 0 {
		for start := 0; start <= len(domain); start++ {
			if start > 0 && domain[start-1] != '.' {
				continue
			}
			for end := start; end < len(domain); end++ {
				if domain[end] != '.' {
					continue
				}
				if l := k.byEntity[domain[start:end]]; l != nil {
					lists = append(lists, l)
				}
			}
		}
	}
	if len(k.anywhere) > 0 {
		lists = append(lists, k.anywhere)
	}
	switch len(lists) {
	case 0:
		return nil
	case 1:
		return lists[0]
	}
	var out []int32
	for _, l := range lists {
		out = append(out, l...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// elemHideSites keys a rule set's domain-scoped hiding rules and its
// exceptions by site. Positions index rs.elemHideRules.
type elemHideSites struct {
	scoped, exceptions siteKeys
	hiding             bool // some rule hides something
}

func (rs *RuleSet) buildElemHideSites() *elemHideSites {
	newKeys := func() siteKeys {
		return siteKeys{byDomain: map[string][]int32{}, byEntity: map[string][]int32{}}
	}
	sites := &elemHideSites{scoped: newKeys(), exceptions: newKeys()}
	for i, rule := range rs.elemHideRules {
		switch {
		case rule.Exception:
			sites.exceptions.add(rule, int32(i))
		case len(rule.IncludeDomains) > 0 || len(rule.ExcludeDomains) > 0:
			sites.hiding = true
			sites.scoped.add(rule, int32(i))
		default:
			sites.hiding = true
		}
	}
	return sites
}

// PrepareElementHiding builds the rule set's site lookups now, rather than
// on its first lookup. Call it before publishing the rule set.
func (rs *RuleSet) PrepareElementHiding() {
	rs.elemHideSites()
}

func (rs *RuleSet) elemHideSites() *elemHideSites {
	if sites := rs.elemSites.Load(); sites != nil {
		return sites
	}
	rs.elemSitesMu.Lock()
	defer rs.elemSitesMu.Unlock()
	if sites := rs.elemSites.Load(); sites != nil {
		return sites
	}
	sites := rs.buildElemHideSites()
	rs.elemSites.Store(sites)
	return sites
}

// HasElementHiding reports whether some rule hides something. Safe to call
// on a nil receiver.
func (rs *RuleSet) HasElementHiding() bool {
	return rs != nil && rs.elemHideSites().hiding
}

// SiteElementHiding is what a rule set's element hiding does on one site,
// selected for that lookup only.
type SiteElementHiding struct {
	// Specific are the selectors of domain-scoped rules that apply on the
	// site and are not excepted there, in rule order, duplicates included.
	// The rule set's generic selectors (GenericElementHideSelectors) apply
	// too, less Excepted.
	Specific []string
	// ExcludeOnly marks positions in Specific with no positive domain.
	// Positions preserve order even if the same selector has both scopes.
	ExcludeOnly map[int]bool
	// Excepted are the distinct selectors a #@# rule excepts on the site.
	Excepted []string
}

// ElementHidingForSite selects the rule set's element hiding for domain
// from its site lookups. Nothing about the site is kept. Safe to call on a
// nil receiver.
func (rs *RuleSet) ElementHidingForSite(domain string) SiteElementHiding {
	var site SiteElementHiding
	if rs == nil {
		return site
	}
	domain = strings.ToLower(domain)
	sites := rs.elemHideSites()
	var excepted map[string]bool
	for _, pos := range sites.exceptions.candidates(domain) {
		rule := rs.elemHideRules[pos]
		if !excepted[rule.Selector] && rule.appliesTo(domain) {
			if excepted == nil {
				excepted = map[string]bool{}
			}
			excepted[rule.Selector] = true
			site.Excepted = append(site.Excepted, rule.Selector)
		}
	}
	for _, pos := range sites.scoped.candidates(domain) {
		rule := rs.elemHideRules[pos]
		if rule.appliesTo(domain) && !excepted[rule.Selector] {
			if len(rule.IncludeDomains) == 0 {
				if site.ExcludeOnly == nil {
					site.ExcludeOnly = make(map[int]bool)
				}
				site.ExcludeOnly[len(site.Specific)] = true
			}
			site.Specific = append(site.Specific, rule.Selector)
		}
	}
	return site
}

// ElementHidingForDomain returns the element hiding CSS for the given
// domain: the generic selectors and the site's specific ones, less
// excepted selectors, combined into one display:none stylesheet. It builds
// all of that for each call and keeps none of it, so the response path
// uses ElementHidingForSite instead. Safe to call on a nil receiver
// (returns nil).
func (rs *RuleSet) ElementHidingForDomain(domain string) *ElementHiding {
	if rs == nil || rs.elemHideIdx == nil {
		return nil
	}
	site := rs.ElementHidingForSite(domain)
	excepted := make(map[string]bool, len(site.Excepted))
	for _, sel := range site.Excepted {
		excepted[sel] = true
	}
	var genericSels []string
	for _, sel := range rs.GenericElementHideSelectors() {
		if !excepted[sel] {
			genericSels = append(genericSels, sel)
		}
	}
	specificSels := site.Specific

	allSels := make([]string, 0, len(genericSels)+len(specificSels))
	allSels = append(allSels, genericSels...)
	allSels = append(allSels, specificSels...)

	if len(allSels) == 0 {
		return nil
	}

	css := strings.Join(allSels, ",\n") + " {\n  display: none !important;\n}\n"
	return &ElementHiding{
		CSS:               css,
		Selectors:         allSels,
		GenericSelectors:  genericSels,
		SpecificSelectors: specificSels,
	}
}

// ScriptletsForDomain returns the scriptlet rules applicable to a domain,
// excluding those suppressed by #@#+js() exceptions.
// Safe to call on a nil receiver (returns nil).
func (rs *RuleSet) ScriptletsForDomain(domain string) []*ScriptletRule {
	return rs.ScriptletsForDomainWithExceptions(domain, nil)
}

// ScriptletsForDomainWithExceptions also applies a higher-priority layer's
// exceptions, without changing either ruleset or letting baseline exceptions
// suppress personal injections.
func (rs *RuleSet) ScriptletsForDomainWithExceptions(domain string, overrides *RuleSet) []*ScriptletRule {
	if rs == nil {
		return nil
	}

	domain = strings.ToLower(domain)

	// Build a set of excepted scriptlet names for this domain
	excepted := make(map[string]bool)
	for _, layer := range []*RuleSet{rs, overrides} {
		if layer == nil {
			continue
		}
		for _, rule := range layer.scriptletRules {
			if rule.Exception && rule.appliesTo(domain) {
				excepted[rule.Name] = true
			}
		}
	}

	var result []*ScriptletRule
	for _, rule := range rs.scriptletRules {
		if rule.Exception {
			continue
		}
		if !rule.appliesTo(domain) {
			continue
		}
		if excepted[rule.Name] {
			continue
		}
		result = append(result, rule)
	}

	return result
}

// Derived returns data a caller derives from the rule set, built by build on
// the first call and shared by every later one, so it lives exactly as long
// as the rule set. The rule set must not change once it is in use: unlike
// the site lookups, derived data is not rebuilt after AddLine. One caller
// (the HTML filter) owns the slot; build must not keep request or browsing
// state.
func (rs *RuleSet) Derived(build func(*RuleSet) any) any {
	rs.derivedOnce.Do(func() { rs.derived = build(rs) })
	return rs.derived
}

// GenericElementHideSelectors returns the selectors of hiding rules with no
// domain constraint, in rule order, before any exception: the generic part
// of every domain's ElementHiding, which then drops the selectors
// ElementHideExceptionSelectors names for that domain.
func (rs *RuleSet) GenericElementHideSelectors() []string {
	if rs == nil {
		return nil
	}
	var sels []string
	for _, rule := range rs.elemHideRules {
		if !rule.Exception && len(rule.IncludeDomains) == 0 && len(rule.ExcludeDomains) == 0 {
			sels = append(sels, rule.Selector)
		}
	}
	return sels
}

// ElementHideExceptionSelectors returns the distinct selectors with a #@#
// exception that applies on domain (IsElementHideExcepted for each).
func (rs *RuleSet) ElementHideExceptionSelectors(domain string) []string {
	return rs.ElementHidingForSite(domain).Excepted
}
