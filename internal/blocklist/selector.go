package blocklist

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ValidateElementHidingRule reports why an element-hiding rule (##) can't be
// used. Other rules, including exceptions (#@#) and scriptlets, return nil:
// they are never injected as CSS.
func ValidateElementHidingRule(line string) error {
	line = strings.TrimSpace(line)
	if isScriptletLine(line) || strings.Contains(line, "#@#") {
		return nil
	}
	if strings.Contains(line, "#?#") || strings.Contains(line, "#$#") {
		return errors.New("extended element hiding syntax (#?#, #$#) is not supported")
	}
	idx := strings.Index(line, "##")
	if idx < 0 {
		return nil
	}
	selector := hidingSelector(line[idx+2:])
	if selector == "" {
		return errors.New("element hiding rule has no selector")
	}
	if err := validateSelector(selector); err != nil {
		return fmt.Errorf("element hiding selector %q: %w", selector, err)
	}
	return nil
}

// SEC-05: this one action is equivalent to our fixed hiding declaration.
// Strip it before selector validation and exception matching. Never emit list CSS.
var hideOnlyAction = regexp.MustCompile(`^:style\([ \t]*(?i:display[ \t]*:[ \t]*none[ \t]*!important)[ \t]*;?[ \t]*\)$`)

func hidingSelector(raw string) string {
	sel := strings.TrimSpace(raw)
	i := strings.LastIndex(sel, ":style(")
	if i < 0 || strings.TrimSpace(sel[:i]) != sel[:i] {
		return sel
	}
	// CSS keywords are ASCII case-insensitive. Go's regexp folds Unicode too.
	for _, c := range sel[i:] {
		if c > 127 {
			return sel
		}
	}
	if hideOnlyAction.MatchString(sel[i:]) {
		return sel[:i]
	}
	return sel
}

// functionalPseudos are the standard CSS pseudo-classes and pseudo-elements
// that take arguments. Any other ":name(" is one of uBlock's procedural
// operators (:has-text, :style, :upward, ...) that browsers reject.
var functionalPseudos = map[string]bool{
	"not": true, "is": true, "where": true, "has": true,
	"nth-child": true, "nth-last-child": true, "nth-of-type": true, "nth-last-of-type": true,
	"nth-col": true, "nth-last-col": true, "lang": true, "dir": true, "state": true,
	"host": true, "host-context": true, "slotted": true, "part": true,
	"cue": true, "cue-region": true, "highlight": true,
}

// validateSelector checks that sel is a selector and nothing more (SEC-05).
// It becomes the prelude of a "sel { display: none !important; }" rule, so it
// must not be able to end that rule or add declarations ({ } ;), swallow what
// follows (comments, unclosed strings or brackets, a trailing escape) or start
// an at-rule, even after a discarded "-->". "(" is only accepted after a
// standard functional pseudo-class: in CSS, url( and other functions read
// quotes and braces differently, so they could turn text this scanner sees
// as quoted into real syntax.
// uBlock's procedural operators, which browsers reject, are refused too.
func validateSelector(sel string) error {
	if sel[0] == '@' || sel[0] == '^' {
		return errors.New("not a CSS selector")
	}
	var quote byte
	var open []byte
	for i := 0; i < len(sel); i++ {
		c := sel[i]
		if c < 0x20 || c == 0x7f {
			return errors.New("contains a control character")
		}
		if c == '\\' {
			if i+1 == len(sel) {
				return errors.New("ends with an escape")
			}
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '{', '}', ';', '<', '@':
			// "@" would start an at-rule, and "<" the "<!--" token.
			return fmt.Errorf("contains %q", c)
		case '-':
			// CSS discards a "-->" token at the start of a rule, which would
			// let the text after it start an at-rule ("--> @layer x").
			if strings.HasPrefix(sel[i:], "-->") {
				return errors.New(`contains "-->"`)
			}
		case '/':
			if i+1 < len(sel) && sel[i+1] == '*' {
				return errors.New("contains a comment")
			}
		case '(':
			return errors.New("contains a function")
		case '[':
			open = append(open, c)
		case ')', ']':
			want := byte('(')
			if c == ']' {
				want = '['
			}
			if len(open) == 0 || open[len(open)-1] != want {
				return fmt.Errorf("unbalanced %q", c)
			}
			open = open[:len(open)-1]
		case ':':
			j := i + 1
			if j < len(sel) && sel[j] == ':' {
				j++
			}
			start := j
			for j < len(sel) && (sel[j] == '-' || sel[j] == '_' || sel[j] >= 'a' && sel[j] <= 'z' ||
				sel[j] >= 'A' && sel[j] <= 'Z' || sel[j] >= '0' && sel[j] <= '9') {
				j++
			}
			if j < len(sel) && sel[j] == '\\' {
				return errors.New("escaped pseudo-class name")
			}
			if j < len(sel) && sel[j] == '(' {
				if name := strings.ToLower(sel[start:j]); !functionalPseudos[name] {
					return fmt.Errorf("unsupported :%s()", name)
				}
				open = append(open, '(')
				i = j
			}
		}
	}
	if quote != 0 {
		return errors.New("unterminated string")
	}
	if len(open) > 0 {
		return fmt.Errorf("unclosed %q", open[len(open)-1])
	}
	return nil
}
