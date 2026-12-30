package main

import "ublproxy/internal/blocklist"

// selectorIndex numbers the element hiding selectors of one list, in list
// order, by the class and id tokens a page must contain for them to match.
// The index for a rule set's generic selectors is derived once per rule set
// (ruleSelectors), from rules alone, and never changes; a response's plan
// applies that response's exceptions to it as a mask (planSegment), so no
// request, client or site ever changes it. It is kept compact because each
// personal rule set has one too.
type selectorIndex struct {
	simple []indexedSelector
	always []string // selectors that cannot be pre-checked, in order
	// classTok and idTok number the tokens simple selectors need (keys share
	// the selector text). Token n's selectors, in order, are
	// tokenSel[tokenStart[n]:tokenStart[n+1]] once the index is finished.
	classTok, idTok map[string]int32
	tokenStart      []int32
	tokenSel        []int32
	building        [][]int32 // per token, until finish
	selectors       int       // selectors added, duplicates included
}

// indexedSelector matches once all need of its tokens were seen.
type indexedSelector struct {
	text string
	need int32
}

// ruleSelectors returns the index of rs's generic selectors, built when the
// rule set is published (or first used) and shared until it is replaced.
func ruleSelectors(rs *blocklist.RuleSet) *selectorIndex {
	return rs.Derived(func(rs *blocklist.RuleSet) any {
		idx := &selectorIndex{}
		for _, sel := range rs.GenericElementHideSelectors() {
			idx.add(sel)
		}
		idx.finish()
		return idx
	}).(*selectorIndex)
}

// add indexes a simple selector by the tokens it needs, or keeps a selector
// that cannot be pre-checked for every page.
func (idx *selectorIndex) add(sel string) {
	idx.selectors++
	simple, ok := splitSelector(sel)
	if !ok {
		idx.always = append(idx.always, sel)
		return
	}
	i := int32(len(idx.simple))
	need := int32(len(simple.classes))
	if simple.id != "" {
		need = 1
		idx.indexToken(&idx.idTok, simple.id, i)
	}
	for _, c := range simple.classes {
		idx.indexToken(&idx.classTok, c, i)
	}
	idx.simple = append(idx.simple, indexedSelector{text: sel, need: need})
}

func (idx *selectorIndex) indexToken(tokens *map[string]int32, token string, selector int32) {
	if *tokens == nil {
		*tokens = map[string]int32{}
	}
	n, ok := (*tokens)[token]
	if !ok {
		n = int32(len(idx.building))
		(*tokens)[token] = n
		idx.building = append(idx.building, nil)
	}
	idx.building[n] = append(idx.building[n], selector)
}

// finish packs the per-token lists into tokenStart and tokenSel.
func (idx *selectorIndex) finish() {
	if idx.building == nil && idx.tokenStart != nil {
		return
	}
	total := 0
	for _, l := range idx.building {
		total += len(l)
	}
	idx.tokenStart = make([]int32, 0, len(idx.building)+1)
	idx.tokenSel = make([]int32, 0, total)
	for _, l := range idx.building {
		idx.tokenStart = append(idx.tokenStart, int32(len(idx.tokenSel)))
		idx.tokenSel = append(idx.tokenSel, l...)
	}
	idx.tokenStart = append(idx.tokenStart, int32(len(idx.tokenSel)))
	idx.building = nil
}

func (idx *selectorIndex) tokens() int { return len(idx.tokenStart) - 1 }

func (idx *selectorIndex) selectorsFor(token int32) []int32 {
	return idx.tokenSel[idx.tokenStart[token]:idx.tokenStart[token+1]]
}

// positions calls f with each position of sel among the simple selectors,
// and reports whether sel is one that cannot be pre-checked instead.
func (idx *selectorIndex) positions(sel string, f func(int32)) (complex bool) {
	simple, ok := splitSelector(sel)
	if !ok {
		return true
	}
	tokens, token := idx.classTok, ""
	if simple.id != "" {
		tokens, token = idx.idTok, simple.id
	} else if len(simple.classes) > 0 {
		token = simple.classes[0]
	}
	n, ok := tokens[token]
	if !ok {
		return false
	}
	for _, i := range idx.selectorsFor(n) {
		if idx.simple[i].text == sel {
			f(i)
		}
	}
	return false
}

// planSegment is one list of a plan's selectors. Plans keep the order the
// per-response merge had (mergeElementHidingSelectors): baseline generic,
// baseline specific, personal generic, personal specific.
type planSegment struct {
	idx *selectorIndex
	// excluded are the simple selectors this response's exceptions remove.
	excluded map[int32]bool
	owned    bool // idx was built for this response and may still grow
}

// addDerived adds a rule set's generic selectors, less the ones excepted
// on this response's site by either rule set.
func (plan *htmlPlan) addDerived(idx *selectorIndex, exceptions ...[]string) {
	seg := planSegment{idx: idx}
	var alwaysOut map[string]bool
	for _, sels := range exceptions {
		for _, sel := range sels {
			complex := idx.positions(sel, func(i int32) {
				if seg.excluded == nil {
					seg.excluded = map[int32]bool{}
				}
				seg.excluded[i] = true
			})
			if complex {
				if alwaysOut == nil {
					alwaysOut = map[string]bool{}
				}
				alwaysOut[sel] = true
			}
		}
	}
	for _, sel := range idx.always {
		if !alwaysOut[sel] {
			plan.always = append(plan.always, sel)
		}
	}
	plan.selectors += len(idx.simple) - len(seg.excluded)
	plan.segments = append(plan.segments, seg)
}

// addSelector adds one selector this response needs beyond derived lists.
func (plan *htmlPlan) addSelector(sel string) {
	if n := len(plan.segments); n == 0 || !plan.segments[n-1].owned {
		plan.segments = append(plan.segments, planSegment{idx: &selectorIndex{}, owned: true})
	}
	idx := plan.segments[len(plan.segments)-1].idx
	before := len(idx.always)
	idx.add(sel)
	if len(idx.always) > before {
		plan.always = append(plan.always, sel)
		return
	}
	plan.selectors++
}
