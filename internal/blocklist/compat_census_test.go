package blocklist

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Filter compatibility census (FILTER_COMPATIBILITY.md). Measurement only:
// each entry goes through the real loader (AddLine) on an empty rule set and
// is classified by where it ended up. When nothing was stored, the reason is
// read from the same predicates AddLine and the selector validator use, so
// this code never decides on its own what the proxy supports.

type entryStatus string

const (
	entryAccepted    entryStatus = "accepted"    // stored and applied as a filter
	entryIgnored     entryStatus = "ignored"     // intentionally no effect: comments, directives, inactive sections
	entryUnsupported entryStatus = "unsupported" // recognised syntax ublproxy does not apply
	entryMalformed   entryStatus = "malformed"   // cannot be parsed as the syntax it looks like
)

var statusOrder = []entryStatus{entryAccepted, entryIgnored, entryUnsupported, entryMalformed}

type entryClass struct {
	Status    entryStatus
	Kind      string
	Detail    string
	scriptlet *ScriptletRule
}

func classifyEntry(line string) entryClass {
	line = strings.TrimSpace(line)
	switch {
	case line == "":
		return entryClass{Status: entryIgnored, Kind: "blank"}
	case strings.HasPrefix(line, "!#if ") || line == "!#else" || line == "!#endif":
		return entryClass{Status: entryIgnored, Kind: "directive"}
	case strings.HasPrefix(line, "!#include"):
		// AddLine reads it as a comment; the included list is never loaded.
		return entryClass{Status: entryUnsupported, Kind: "include"}
	case line == "#@#":
		return entryClass{Status: entryMalformed, Kind: "selector", Detail: "empty selector"}
	case strings.HasPrefix(line, "#@#+js("):
		return entryClass{Status: entryUnsupported, Kind: "generic-scriptlet-exception", Detail: "read as a comment", scriptlet: parseScriptletRule(line)}
	case strings.HasPrefix(line, "#@#"):
		// AddLine reads every line starting with "#" but not "##" as a
		// hosts-file comment, so generic unhide rules never load.
		return entryClass{Status: entryUnsupported, Kind: "generic-cosmetic-exception", Detail: "read as a comment"}
	case strings.HasPrefix(line, "#?#") || strings.HasPrefix(line, "#$#") || strings.HasPrefix(line, "#@?#") || strings.HasPrefix(line, "#@$#"):
		return entryClass{Status: entryUnsupported, Kind: "extended-cosmetic", Detail: "read as a comment"}
	case line[0] == '!' || line[0] == '#' && !strings.HasPrefix(line, "##"):
		return entryClass{Status: entryIgnored, Kind: "comment"}
	case line[0] == '[':
		return entryClass{Status: entryIgnored, Kind: "header"}
	}

	rs := NewRuleSet()
	var warning string
	rs.OnWarning = func(msg string) { warning = msg }
	rs.AddLine(line)

	if c, ok := classifyHostsLine(line, rs); ok {
		return c
	}
	if warning != "" {
		if strings.HasSuffix(warning, ": empty pattern after options") {
			// Valid elsewhere ("$removeparam=fbclid" applies to every URL),
			// but Compile requires a pattern.
			return entryClass{Status: entryUnsupported, Kind: "options-only", Detail: warning}
		}
		if strings.Contains(warning, ": unsupported option ") {
			return entryClass{Status: entryUnsupported, Kind: "option", Detail: warning}
		}
		return entryClass{Status: entryMalformed, Kind: "network", Detail: warning}
	}

	switch {
	case len(rs.scriptletRules) > 0:
		return classifyScriptlet(rs.scriptletRules[0])
	case len(rs.elemHideRules) > 0:
		if rs.elemHideRules[0].Exception {
			return entryClass{Status: entryAccepted, Kind: "element-hiding-exception"}
		}
		return entryClass{Status: entryAccepted, Kind: "element-hiding"}
	case len(rs.hosts) > 0:
		return entryClass{Status: entryAccepted, Kind: "hostname"}
	case len(rs.badfilters) > 0:
		return entryClass{Status: entryAccepted, Kind: "badfilter"}
	case len(rs.removeParamRules) > 0:
		return entryClass{Status: entryAccepted, Kind: "removeparam"}
	case len(rs.cspRules)+len(rs.cspExceptions) > 0:
		return entryClass{Status: entryAccepted, Kind: "csp"}
	case len(rs.permRules)+len(rs.permExceptions) > 0:
		return entryClass{Status: entryAccepted, Kind: "permissions"}
	case len(rs.headerRules)+len(rs.headerExceptions) > 0:
		return entryClass{Status: entryAccepted, Kind: "header"}
	case len(rs.redirectRules)+len(rs.redirectExc) > 0:
		return entryClass{Status: entryAccepted, Kind: "redirect"}
	}
	if rule := firstRule(rs.exceptions, rs.domainExc); rule != nil {
		if rule.options.RemoveParamAll || rule.options.RemoveParam != "" {
			// #52: AddException stores this as an ordinary allowlist entry.
			return entryClass{Status: entryUnsupported, Kind: "removeparam-exception-broadened", Detail: "does not exempt parameters and can cancel ordinary blocking"}
		}
		if opt := rule.options.Unsupported; opt != "" {
			// AddException keeps these; the exception applies as if the
			// option were absent, which only means blocking less.
			return entryClass{Status: entryAccepted, Kind: "network-exception-broadened", Detail: "option " + opt + " ignored"}
		}
		return entryClass{Status: entryAccepted, Kind: "network-exception"}
	}
	if rule := firstRule(rs.rules, rs.domainRules); rule != nil {
		if rule.options.IncludeTypes == ResourcePopup {
			return entryClass{Status: entryUnsupported, Kind: "popup", Detail: "stored, but no proxied request is a popup"}
		}
		return entryClass{Status: entryAccepted, Kind: "network"}
	}

	// Nothing stored and no warning: AddLine dropped the entry silently.
	if isScriptletLine(line) {
		if parseScriptletRule(line) == nil && strings.HasSuffix(line, "#@#+js()") {
			return entryClass{Status: entryUnsupported, Kind: "scriptlet-exception-all"}
		}
		return entryClass{Status: entryMalformed, Kind: "scriptlet"}
	}
	if strings.Contains(line, "#@#") {
		// parseElementHideRule checks "#@#" first and only drops it when the
		// selector is empty.
		return entryClass{Status: entryMalformed, Kind: "selector", Detail: "empty selector"}
	}
	// Same order as parseElementHideRule: "#?##id" contains "##" too, and
	// lines with no "##" at all reach this point as well.
	if strings.Contains(line, "#?#") || strings.Contains(line, "#$#") {
		return entryClass{Status: entryUnsupported, Kind: "extended-cosmetic"}
	}
	if idx := strings.Index(line, "##"); idx >= 0 {
		err := ValidateElementHidingRule(line)
		selector := strings.TrimSpace(line[idx+2:])
		if err == nil {
			return entryClass{Status: entryMalformed, Kind: "selector", Detail: "dropped by parseElementHideRule"}
		}
		switch {
		case strings.HasPrefix(selector, "^"):
			return entryClass{Status: entryUnsupported, Kind: "html-filtering"}
		case strings.Contains(err.Error(), ": contains '{'") && strings.HasSuffix(selector, "}"):
			// "selector { declarations }": CSS injection in other blockers.
			return entryClass{Status: entryUnsupported, Kind: "css-injection", Detail: err.Error()}
		case strings.Contains(err.Error(), ": unsupported :"):
			return entryClass{Status: entryUnsupported, Kind: "procedural-cosmetic", Detail: err.Error()}
		}
		return entryClass{Status: entryMalformed, Kind: "selector", Detail: err.Error()}
	}
	return entryClass{Status: entryIgnored, Kind: "unrecognised"}
}

// classifyHostsLine handles hosts-file lines that parseHostsFileLine
// rejects. AddLine then compiles them as URL patterns containing a space,
// which no request URL can match (see ValidateEntry).
func classifyHostsLine(line string, rs *RuleSet) (entryClass, bool) {
	if strings.HasPrefix(line, "::1 ") {
		return entryClass{Status: entryIgnored, Kind: "hosts-local"}, true
	}
	if !strings.HasPrefix(line, "0.0.0.0 ") && !strings.HasPrefix(line, "127.0.0.1 ") || len(rs.hosts) > 0 {
		return entryClass{}, false
	}
	const detail = "kept as a URL pattern that cannot match"
	switch strings.Fields(line)[1] {
	case "localhost", "local", "0.0.0.0", "broadcasthost":
		return entryClass{Status: entryIgnored, Kind: "hosts-local", Detail: detail}, true
	}
	return entryClass{Status: entryMalformed, Kind: "hosts", Detail: detail}, true
}

func classifyScriptlet(r *ScriptletRule) entryClass {
	c := entryClass{Status: entryAccepted, Kind: "scriptlet", scriptlet: r}
	_, implemented := scriptletLibrary[canonicalScriptlet(r.Name)]
	switch {
	case r.Exception && !implemented:
		c.Status, c.Kind = entryUnsupported, "scriptlet-exception-unknown"
	case r.Exception:
		c.Kind = "scriptlet-exception"
	case !implemented:
		c.Status, c.Kind = entryUnsupported, "scriptlet-unknown"
	case ScriptletSource(r.Name, r.Args) == "":
		c.Status, c.Kind = entryUnsupported, "scriptlet-arguments"
	}
	if c.Status != entryAccepted {
		c.Detail = r.Name
	}
	return c
}

func canonicalScriptlet(name string) string {
	if c, ok := scriptletAliases[name]; ok {
		return c
	}
	return name
}

func firstRule(list []*Rule, index map[string][]*Rule) *Rule {
	if len(list) > 0 {
		return list[0]
	}
	for _, rules := range index {
		return rules[0]
	}
	return nil
}

type scriptletCount struct {
	Canonical   string
	Implemented bool
	Rules       int
	Exceptions  int
}

type census struct {
	Lines      int
	Status     map[entryStatus]int
	Kinds      map[string]int // "status/kind"
	Scriptlets map[string]scriptletCount
}

// censusReader classifies every line of a list, using the loader's own
// preprocessor for conditional sections. visit may be nil.
func censusReader(r io.Reader, visit func(n int, line string, c entryClass)) (census, error) {
	c := census{Status: map[entryStatus]int{}, Kinds: map[string]int{}, Scriptlets: map[string]scriptletCount{}}
	err := scanSource(r, func(n int, line string, state sourceLineState) {
		var e entryClass
		switch state {
		case sourceLineDirective:
			e = entryClass{Status: entryIgnored, Kind: "directive"}
		case sourceLineInactive:
			e = entryClass{Status: entryIgnored, Kind: "inactive-conditional"}
		default:
			e = classifyEntry(line)
		}
		c.Lines++
		c.Status[e.Status]++
		c.Kinds[string(e.Status)+"/"+e.Kind]++
		if s := e.scriptlet; s != nil {
			sc := c.Scriptlets[s.Name]
			sc.Canonical = canonicalScriptlet(s.Name)
			_, sc.Implemented = scriptletLibrary[sc.Canonical]
			if s.Exception {
				sc.Exceptions++
			} else {
				sc.Rules++
			}
			c.Scriptlets[s.Name] = sc
		}
		if visit != nil {
			visit(n, line, e)
		}
	})
	return c, err
}

// Format renders the census deterministically for golden files and logs.
func (c census) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "lines %d\n", c.Lines)
	for _, s := range statusOrder {
		fmt.Fprintf(&b, "%-11s %d\n", s, c.Status[s])
	}
	kinds := make([]string, 0, len(c.Kinds))
	for k := range c.Kinds {
		kinds = append(kinds, k)
	}
	rank := map[string]int{}
	for i, s := range statusOrder {
		rank[string(s)] = i
	}
	sort.Slice(kinds, func(i, j int) bool {
		si, sj := strings.SplitN(kinds[i], "/", 2)[0], strings.SplitN(kinds[j], "/", 2)[0]
		if si != sj {
			return rank[si] < rank[sj]
		}
		return kinds[i] < kinds[j]
	})
	b.WriteString("\n")
	for _, k := range kinds {
		fmt.Fprintf(&b, "%-44s %d\n", k, c.Kinds[k])
	}
	var missing []string
	for name, s := range c.Scriptlets {
		if !s.Implemented {
			missing = append(missing, name)
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		a, z := c.Scriptlets[missing[i]], c.Scriptlets[missing[j]]
		if a.Rules+a.Exceptions != z.Rules+z.Exceptions {
			return a.Rules+a.Exceptions > z.Rules+z.Exceptions
		}
		return missing[i] < missing[j]
	})
	fmt.Fprintf(&b, "\nunimplemented scriptlets %d (name [-> alias target] rules exceptions)\n", len(missing))
	for _, name := range missing {
		s := c.Scriptlets[name]
		label := name
		if s.Canonical != name {
			label += " -> " + s.Canonical
		}
		fmt.Fprintf(&b, "%-44s %d %d\n", label, s.Rules, s.Exceptions)
	}
	return b.String()
}
