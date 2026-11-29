package compiler

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/cawalch/go-yara/ast"
	"github.com/cawalch/go-yara/regex"
)

func (s *Scanner) getNonTextMatches(
	cache *nonTextMatchCache,
	index int,
	usesharedAutomaton bool,
) ([]matchSpan, bool) {
	return s.getNonTextMatchesForLimit(cache, index, usesharedAutomaton, false)
}

func (s *Scanner) getRuleNonTextMatches(cache *nonTextMatchCache, index int, useShared bool) ([]matchSpan, bool) {
	firstOnly := s.matchCtx.maxMatchesPerPattern == 1 && s.matchCtx.matchFilter == nil
	return s.getNonTextMatchesForLimit(cache, index, useShared, firstOnly)
}

//nolint:revive // argument-limit: cache limits stay explicit on the hot path
func (s *Scanner) getNonTextMatchesForLimit(cache *nonTextMatchCache, index int, useShared, firstOnly bool) ([]matchSpan, bool) {
	if matches, ready := cache.getForLimit(index, firstOnly); ready {
		return matches, true
	}
	if useShared && index >= 0 && index < len(s.program.sharedNonTextCaches) &&
		s.program.sharedNonTextCaches[index] {
		return nil, true
	}
	return nil, false
}

// textVerifyMemo caches one exact-text verdict inside a single shared-automaton
// pass. Rules declaring byte-identical patterns are registered as separate
// automaton strings yet verify the same bytes at the same offset, so the key is
// pattern content plus offset; the data buffer needs no key because it cannot
// change mid-pass. Fullword is entry-specific and is never cached.
type textVerifyMemo struct {
	pattern  []byte
	offset   int64
	verified bool
	noCase   bool
}

// extractGlobalMatchesInt uses the sharedLookup table for O(1) integer routing
// instead of parsing colon-delimited string IDs.
func (s *Scanner) extractGlobalMatchesInt(
	ctx context.Context,
	data []byte,
) error {
	lookup := s.program.sharedLookup
	rules := s.program.Rules
	globalByRule := s.globalMatches
	fastSeen := s.fastSeen
	// Negative offset makes the empty slot unmatchable. The memo lives only for
	// this pass over data, so a reused Scanner cannot reuse a stale verdict.
	memo := textVerifyMemo{offset: -1}
	if s.fastScan && len(fastSeen) > 0 {
		clear(fastSeen)
	}
	yield := func(match acMatch) bool {
		if match.StringIndex < 0 || match.StringIndex >= len(lookup) {
			return true
		}

		entry := &lookup[match.StringIndex]
		if entry.combined != nil {
			match.StringIndex = entry.combined.leader
			previous := s.prefilterCandidates[match.StringIndex]
			if len(previous) > 0 && previous[len(previous)-1] == match.Backtrack {
				return true
			}
		}
		if entry.Kind == StringKindRegex || entry.Kind == StringKindHex {
			if len(s.prefilterCandidates[match.StringIndex]) == 0 {
				s.touchedPrefilterCandidates = append(s.touchedPrefilterCandidates, match.StringIndex)
			}
			s.prefilterCandidates[match.StringIndex] = append(
				s.prefilterCandidates[match.StringIndex],
				match.Backtrack,
			)
			return true
		}
		if entry.RuleIndex < 0 || entry.RuleIndex >= len(rules) {
			return true
		}

		rule := rules[entry.RuleIndex]
		if entry.StringIdx < 0 || entry.StringIdx >= len(rule.IndexToStringID) {
			return true
		}

		info := s.program.sharedAutomaton.strings[match.StringIndex]
		strID := rule.IndexToStringID[entry.StringIdx]
		offset := int64(match.Backtrack)
		isWide := (info.Flags & regex.FlagsWide) != 0
		isNocase := (info.Flags & regex.FlagsNoCase) != 0
		fastDedup := s.fastScan && rule.FastScanSafe
		useSeen := fastDedup && len(rule.IndexToStringID) > 1
		if fastDedup && !useSeen && len(globalByRule[entry.RuleIndex]) != 0 {
			return true
		}
		var fastKey uint64
		if useSeen {
			var ok bool
			fastKey, ok = packFastScanKey(entry.RuleIndex, entry.StringIdx)
			if !ok {
				return true
			}
			if fastSeen[fastKey] {
				return true
			}
			if fastSeen == nil {
				fastSeen = make(map[uint64]bool)
				s.fastSeen = fastSeen
			}
		}
		if fastDedup || s.hookMask&hookBitPatternProfile == 0 {
			verified := memo.verified
			if memo.offset != offset || memo.noCase != isNocase || !bytes.Equal(memo.pattern, info.Data) {
				candidate := Match{
					Pattern: strID,
					Offset:  offset,
					Length:  info.Length,
				}
				verified = verifyTextMatch(data, candidate, info.Data, isNocase)
				memo = textVerifyMemo{
					pattern:  info.Data,
					offset:   offset,
					verified: verified,
					noCase:   isNocase,
				}
			}
			if !verified ||
				(entry.hasFullword && !isFullwordMatch(data, int(offset), info.Length, isWide)) {
				return true
			}
		}
		if useSeen {
			fastSeen[fastKey] = true
		}
		globalEntry := globalMatchEntry{
			offset:        offset,
			sharedString:  mustACIndex(match.StringIndex),
			ruleStringIdx: mustACIndex(entry.StringIdx),
		}
		if len(globalByRule[entry.RuleIndex]) == 0 {
			s.touchedGlobalMatches = append(s.touchedGlobalMatches, entry.RuleIndex)
		}
		globalByRule[entry.RuleIndex] = append(globalByRule[entry.RuleIndex], globalEntry)
		if entry.canTriggerRule || s.hookMask&(hookBitTelemetry|hookBitRuleProfile|hookBitPatternProfile) != 0 {
			s.markCandidateRule(entry.RuleIndex)
		}
		return true
	}
	// Keep concrete search entry points so background scans avoid cancellation
	// polling while both paths share the same candidate-routing callback.
	skipGate := s.skipSharedTeddyGate
	s.skipSharedTeddyGate = false
	done := ctx.Done()
	if done == nil {
		s.program.sharedAutomaton.search(data, skipGate, yield)
	} else {
		s.program.sharedAutomaton.searchWithCancel(data, done, skipGate, yield)
	}
	if scanCanceled(done) {
		return ctx.Err()
	}
	return s.populateNonTextPrefilterCache(ctx, data, &s.nonTextCache)
}

// addStaticMatchesInt adds matches routed by integer indices to the match context.
//
//nolint:revive // hot path keeps prepared match state explicit
func (s *Scanner) addStaticMatchesInt(
	ctx context.Context,
	rule *CompiledRule,
	data []byte,
	entries []globalMatchEntry,
) error {
	done := s.matchCtx.cancelDone
	sharedStrings := s.program.sharedAutomaton.strings
	verifyInAdd := s.hookMask&hookBitPatternProfile != 0
	if len(entries) == 1 && !verifyInAdd && done == nil {
		entry := entries[0]
		id := rule.IndexToStringID[entry.ruleStringIdx]
		length := sharedStrings[entry.sharedString].Length
		s.matchCtx.addMatchSpanSlot(int(entry.ruleStringIdx), id, matchSpan{Offset: entry.offset, Length: length})
		return nil
	}
	for index, e := range entries {
		if scanCanceledAt(done, index) {
			return ctx.Err()
		}
		strID := rule.IndexToStringID[e.ruleStringIdx]
		info := sharedStrings[e.sharedString]
		if verifyInAdd {
			m := Match{Pattern: strID, Offset: e.offset, Length: info.Length}
			isWide := (info.Flags & regex.FlagsWide) != 0
			isNocase := (info.Flags & regex.FlagsNoCase) != 0
			if !verifyTextMatch(data, m, info.Data, isNocase) ||
				!matchPassesModifiers(data, m, rule.StringModifiers[strID], isWide) {
				continue
			}
		}
		s.matchCtx.addMatchSpanSlot(int(e.ruleStringIdx), strID, matchSpan{Offset: e.offset, Length: info.Length})
	}
	if scanCanceled(done) {
		return ctx.Err()
	}
	return nil
}

func packFastScanKey(ruleIndex, stringIndex int) (uint64, bool) {
	if ruleIndex < 0 || stringIndex < 0 ||
		uint64(ruleIndex) > math.MaxUint32 || uint64(stringIndex) > math.MaxUint32 {
		return 0, false
	}
	key := uint64(ruleIndex)<<32 | uint64(stringIndex)
	return key, true
}

func (s *Scanner) addLocalTextMatches(ctx context.Context, rule *CompiledRule, data []byte) error {
	done := ctx.Done()
	if rule == nil || rule.automaton == nil || len(data) == 0 {
		if scanCanceled(done) {
			return ctx.Err()
		}
		return nil
	}
	if s.matchCtx.maxMatchesPerPattern <= 0 || s.matchCtx.matchFilter != nil {
		yield := func(match acMatch) bool {
			s.recordLocalCandidate(match.StringID)
			acceptAutomatonMatch(s.matchCtx, rule, data, match)
			return s.matchLimitErr == nil
		}
		if done == nil {
			rule.automaton.Search(data, yield)
		} else {
			rule.automaton.SearchWithCancel(data, done, yield)
		}
		if scanCanceled(done) {
			return ctx.Err()
		}
		return nil
	}

	matched := make(map[string]bool, len(rule.TextPatterns))
	yield := func(match acMatch) bool {
		s.recordLocalCandidate(match.StringID)
		if matched[match.StringID] {
			return true
		}
		if acceptAutomatonMatch(s.matchCtx, rule, data, match) {
			matched[match.StringID] = true
			if len(matched) == len(rule.TextPatterns) {
				return false
			}
		}
		return true
	}
	if ctx.Done() == nil {
		rule.automaton.Search(data, yield)
	} else {
		rule.automaton.SearchWithCancel(data, ctx.Done(), yield)
	}
	return ctx.Err()
}

func (s *Scanner) populateFixedRegexCache(
	ctx context.Context,
	data []byte,
	cache *nonTextMatchCache,
) error {
	dispatch := s.program.fixedRegexScan
	if dispatch == nil || len(data) == 0 || !shouldUseFixedRegexDispatch(data, dispatch) {
		return ctx.Err()
	}
	done := ctx.Done()
	for position, value := range data {
		if scanCanceledAt(done, position) {
			for _, cacheIndex := range dispatch.cacheIndices {
				cache.matches[cacheIndex] = cache.matches[cacheIndex][:0]
			}
			return ctx.Err()
		}
		for _, entryIndex := range dispatch.buckets[value] {
			entry := &dispatch.entries[entryIndex]
			if entry.wide && (position+1 >= len(data) || data[position+1] != 0) {
				continue
			}
			start := position - entry.atomOffset
			if start < 0 {
				continue
			}
			flags := entry.pattern.Flags &^ regex.FlagsWide
			if entry.wide {
				flags |= regex.FlagsWide
			}
			matched, startOffset, endOffset := execRegexMatchAtBounded(nil, &entry.pattern, data, flags, entry.wide, start, s.maxMatchSpan, done)
			if !matched {
				continue
			}
			absoluteStart := start + startOffset
			absoluteEnd := start + endOffset
			if absoluteEnd < absoluteStart {
				continue
			}
			match := Match{Offset: int64(absoluteStart), Length: absoluteEnd - absoluteStart}
			if matchPassesModifiers(data, match, entry.modifiers, entry.wide && flags&regexASCIIWordBoundary == 0) {
				cache.matches[entry.cacheIndex] = append(cache.matches[entry.cacheIndex], matchSpan{
					Offset: match.Offset,
					Length: match.Length,
				})
			}
		}
	}
	for _, order := range dispatch.cacheOrder {
		matches := cache.matches[order.cacheIndex]
		slices.SortStableFunc(matches, func(left, right matchSpan) int {
			leftPreferred := (left.Length == order.wideLength) == order.preferWide
			rightPreferred := (right.Length == order.wideLength) == order.preferWide
			switch {
			case leftPreferred == rightPreferred:
				return 0
			case leftPreferred:
				return -1
			default:
				return 1
			}
		})
	}
	for _, cacheIndex := range dispatch.cacheIndices {
		cache.set(cacheIndex, cache.matches[cacheIndex])
	}
	return ctx.Err()
}

func shouldUseSharedPatternAutomaton(data []byte, program *CompiledProgram) bool {
	if program == nil || program.sharedAutomaton == nil || len(program.sharedLookup) == 0 {
		return false
	}
	// Text strings rely on the shared automaton, and large non-text sets have
	// already crossed the compile-time threshold where one pass wins broadly.
	if len(program.sharedLookup) >= minSharedNonTextEntries || program.sharedHasTextOrAlternative {
		return true
	}

	// Small non-text automata are profitable when their root bytes are sparse
	// in the input. Candidate-dense roots make the AC state machine more
	// expensive than independent SIMD literal searches, so sample the input.
	//
	// The independent path performs one search per entry, while the sparse-root
	// automaton performs one search per distinct root byte. Scale the tolerated
	// root density by that entries-per-root reuse ratio. This retains the old
	// one-hit-per-32-bytes crossover when every entry has its own root, while
	// avoiding repeated full-input scans when many entries share a root.
	if len(data) == 0 || len(program.sharedAutomaton.rootBytes) == 0 {
		return false
	}
	const (
		sampleBlocks     = 8
		sampleBlockSize  = 32
		rootDensityScale = 32
	)
	samples := 0
	rootHits := 0
	shared := program.sharedAutomaton
	sampleAt := func(position int) {
		// A compiled automaton's goto table is closed over failure links, so an
		// absent root edge reads back as 0 rather than -1. No real transition can
		// target the root, so 0 is the "no root edge" test. Comparing against -1
		// here would count every byte as a root hit and stop the shared automaton
		// from ever being selected. The construction states are released after
		// Compile, so the sampler reads the retained flat root row.
		if shared.rootHasEdge(data[position]) {
			rootHits++
		}
		samples++
	}
	if len(data) <= sampleBlocks*sampleBlockSize {
		for position := range data {
			sampleAt(position)
		}
	} else {
		maxStart := len(data) - sampleBlockSize
		for block := range sampleBlocks {
			start := block * maxStart / (sampleBlocks - 1)
			for position := start; position < start+sampleBlockSize; position++ {
				sampleAt(position)
			}
		}
	}
	return rootHits*rootDensityScale*len(program.sharedAutomaton.rootBytes) <
		samples*len(program.sharedLookup)
}

func shouldUseFixedRegexDispatch(data []byte, dispatch *fixedRegexDispatch) bool {
	if len(data) == 0 || dispatch == nil {
		return false
	}
	const maxSamples = 1024
	stride := max(1, len(data)/maxSamples)
	if stride > 1 {
		stride++
	}
	samples := 0
	bucketHits := 0
	for position := 0; position < len(data) && samples < maxSamples; position += stride {
		bucketHits += len(dispatch.buckets[data[position]])
		samples++
	}
	// Below roughly one routed pattern per sixteen sampled bytes, SIMD-backed
	// per-pattern searches are cheaper than scalar dispatch over the whole file.
	return bucketHits*16 >= samples
}

//nolint:revive // cache and cancellation state stay explicit on the matching hot path
type localRegexEntry struct {
	id           string
	slot         int
	pattern      RegexPattern
	modifiers    []ast.StringModifier
	wideAndASCII bool
}

type localHexEntry struct {
	id        string
	slot      int
	pattern   *HexPattern
	modifiers []ast.StringModifier
}

//nolint:revive // argument-limit: hot-path non-text matcher
func (s *Scanner) addLocalNonTextMatches(
	ctx context.Context,
	rule *CompiledRule,
	data []byte,
	cache *nonTextMatchCache,
	usesharedAutomaton bool,
	canShortCircuit bool,
) error {
	done := ctx.Done()
	if rule == nil {
		if scanCanceled(done) {
			return ctx.Err()
		}
		return nil
	}
	if !rule.localNonTextBuilt {
		return s.addLocalNonTextMatchesFromMaps(ctx, rule, data, cache, usesharedAutomaton, canShortCircuit)
	}
	for i := range rule.localRegexes {
		if scanCanceled(done) {
			return ctx.Err()
		}
		entry := &rule.localRegexes[i]
		hasMorePatterns := i+1 < len(rule.localRegexes) || len(rule.localHexes) != 0
		if matches, ok := s.getRuleNonTextMatches(cache, entry.pattern.cacheIndex, usesharedAutomaton); ok {
			s.matchCtx.addMatchSpansSlot(entry.slot, entry.id, matches)
			if entry.wideAndASCII {
				s.matchCtx.normalizeRegexEncodingMatchesSlot(entry.slot, entry.id)
			}
			if canShortCircuit && hasMorePatterns && len(s.matchCtx.spansForSlot(entry.slot, entry.id)) > 0 && s.isRuleConditionSatisfied(rule) {
				return nil
			}
			continue
		}
		addRegexMatchesWithModifiersCached(s.matchCtx, entry.id, entry.pattern, data, entry.modifiers, &s.regexByteSetCache)
		s.storeNonTextCacheSlot(cache, entry.pattern.cacheIndex, entry.slot, entry.id)
		if canShortCircuit && hasMorePatterns && len(s.matchCtx.spansForSlot(entry.slot, entry.id)) > 0 && s.isRuleConditionSatisfied(rule) {
			return nil
		}
	}
	for i := range rule.localHexes {
		if scanCanceled(done) {
			return ctx.Err()
		}
		entry := &rule.localHexes[i]
		if entry.pattern != nil {
			if matches, ok := s.getRuleNonTextMatches(cache, entry.pattern.cacheIndex, usesharedAutomaton); ok {
				s.matchCtx.addMatchSpansSlot(entry.slot, entry.id, matches)
				if canShortCircuit && i+1 < len(rule.localHexes) && len(s.matchCtx.spansForSlot(entry.slot, entry.id)) > 0 && s.isRuleConditionSatisfied(rule) {
					return nil
				}
				continue
			}
		}
		stoppedEarly := false
		findPreparedHexMatchesEach(entry.pattern, data, done, &s.hexScratch, func(m Match) bool {
			m.Pattern = entry.id
			if matchPassesModifiers(data, m, entry.modifiers, false) {
				s.matchCtx.addMatchSpanSlot(entry.slot, entry.id, matchSpan{Offset: m.Offset, Length: m.Length})
				if canShortCircuit && len(s.matchCtx.spansForSlot(entry.slot, entry.id)) > 0 && s.isRuleConditionSatisfied(rule) {
					stoppedEarly = true
					return false
				}
			}
			return true
		})
		if entry.pattern != nil && !stoppedEarly && !scanCanceled(done) {
			s.storeNonTextCacheSlot(cache, entry.pattern.cacheIndex, entry.slot, entry.id)
		}
		if canShortCircuit && i+1 < len(rule.localHexes) && len(s.matchCtx.spansForSlot(entry.slot, entry.id)) > 0 && s.isRuleConditionSatisfied(rule) {
			return nil
		}
	}
	if scanCanceled(done) {
		return ctx.Err()
	}
	return nil
}

//nolint:revive // argument-limit: fallback map-based non-text matcher
func (s *Scanner) addLocalNonTextMatchesFromMaps(
	ctx context.Context,
	rule *CompiledRule,
	data []byte,
	cache *nonTextMatchCache,
	usesharedAutomaton bool,
	canShortCircuit bool,
) error {
	done := ctx.Done()
	for id, regexInfo := range rule.RegexPatterns {
		if scanCanceled(done) {
			return ctx.Err()
		}
		modifiers := rule.StringModifiers[id]
		if matches, ok := s.getRuleNonTextMatches(cache, regexInfo.cacheIndex, usesharedAutomaton); ok {
			addCachedMatches(s.matchCtx, id, matches)
			if hasModifier(modifiers, ast.StringModifierWide) && hasModifier(modifiers, ast.StringModifierASCII) {
				s.matchCtx.normalizeRegexEncodingMatches(id)
			}
			if canShortCircuit && len(s.matchCtx.spansFor(id)) > 0 && s.isRuleConditionSatisfied(rule) {
				return nil
			}
			continue
		}
		addRegexMatchesWithModifiersCached(s.matchCtx, id, regexInfo, data, modifiers, &s.regexByteSetCache)
		s.storeNonTextCacheSlot(cache, regexInfo.cacheIndex, -1, id)
		if canShortCircuit && len(s.matchCtx.spansFor(id)) > 0 && s.isRuleConditionSatisfied(rule) {
			return nil
		}
	}
	for id, pattern := range rule.HexPatterns {
		if scanCanceled(done) {
			return ctx.Err()
		}
		if pattern != nil {
			if matches, ok := s.getRuleNonTextMatches(cache, pattern.cacheIndex, usesharedAutomaton); ok {
				addCachedMatches(s.matchCtx, id, matches)
				if canShortCircuit && len(s.matchCtx.spansFor(id)) > 0 && s.isRuleConditionSatisfied(rule) {
					return nil
				}
				continue
			}
		}
		stoppedEarly := false
		findPreparedHexMatchesEach(pattern, data, done, &s.hexScratch, func(m Match) bool {
			m.Pattern = id
			if matchPassesModifiers(data, m, rule.StringModifiers[id], false) {
				s.matchCtx.AddMatch(m)
				if canShortCircuit && len(s.matchCtx.spansFor(id)) > 0 && s.isRuleConditionSatisfied(rule) {
					stoppedEarly = true
					return false
				}
			}
			return true
		})
		if pattern != nil && !stoppedEarly && !scanCanceled(done) {
			s.storeNonTextCacheSlot(cache, pattern.cacheIndex, -1, id)
		}
		if canShortCircuit && len(s.matchCtx.spansFor(id)) > 0 && s.isRuleConditionSatisfied(rule) {
			return nil
		}
	}
	if scanCanceled(done) {
		return ctx.Err()
	}
	return nil
}

//nolint:revive // argument-limit: hot-path helper avoids string-keyed map lookup
func (s *Scanner) storeNonTextCacheSlot(cache *nonTextMatchCache, cacheIndex, slot int, id string) {
	if cacheIndex < 0 || cacheIndex >= len(cache.matches) || s.matchCtx.matchFilter != nil || scanCanceled(s.matchCtx.cancelDone) {
		return
	}
	var spans []matchSpan
	if slot < 0 {
		spans = s.matchCtx.spansFor(id)
	} else {
		spans = s.matchCtx.spansForSlot(slot, id)
	}
	state := nonTextCacheComplete
	// An empty result is complete even with a cap. A retained span at the
	// cap may hide later occurrences that another rule needs.
	if limit := s.matchCtx.maxMatchesPerPattern; limit > 0 && len(spans) >= limit {
		if limit != 1 {
			return
		}
		state = nonTextCacheFirstMatch
	}
	cache.setWithState(cacheIndex, append(cache.matches[cacheIndex][:0], spans...), state)
}

func addCachedMatches(ctx *MatchContext, id string, matches []matchSpan) {
	for _, match := range matches {
		ctx.addMatchSpan(id, match)
	}
}

func (s *Scanner) prepareInterpreter(rule *CompiledRule) {
	s.matchCtx.externalValues = s.externalValues
	s.interp.moduleData = s.moduleData
	s.interp.resetMemory()
	s.interp.stringArena = s.interp.stringArena[:0]

	s.interp.setCurrentCompiledRule(rule)
	s.interp.SetMatchContext(s.matchCtx)
	s.interp.SetRuleResultsDense(s.ruleResultsDense)
	s.setExternalVariables(rule)
	s.setGlobalVariables(rule)
}

func (s *Scanner) setExternalVariables(rule *CompiledRule) {
	if len(rule.ExternalSlots) == 0 {
		return
	}
	for name, slot := range rule.ExternalSlots {
		value, ok := s.externalValues[name]
		if !ok {
			s.interp.memory[slot] = Value{Type: ValueTypeUndefined}
			continue
		}
		s.interp.storeMemory(slot, value.toInterpreterValue(s.interp))
	}
}

func (s *Scanner) setGlobalVariables(rule *CompiledRule) {
	if len(rule.GlobalSlots) == 0 {
		return
	}
	for name, slot := range rule.GlobalSlots {
		value, ok := rule.GlobalValues[name]
		if !ok {
			s.interp.memory[slot] = Value{Type: ValueTypeUndefined}
			continue
		}
		s.interp.storeMemory(slot, value.toInterpreterValue(s.interp))
	}
}

func (v compiledGlobalValue) toInterpreterValue(interp *Interpreter) Value {
	switch v.valueType {
	case ValueTypeInt:
		return Value{Type: ValueTypeInt, IntVal: v.intVal}
	case ValueTypeDouble:
		return Value{Type: ValueTypeDouble, DoubleVal: v.doubleVal}
	case ValueTypeString:
		idx := len(interp.stringArena)
		interp.stringArena = append(interp.stringArena, v.stringVal)
		return Value{Type: ValueTypeString, StringRef: int64(idx)}
	default:
		return Value{Type: ValueTypeUndefined}
	}
}

// SetExternalVariables replaces runtime values for declared external variables.
func (s *Scanner) SetExternalVariables(vars map[string]any) error {
	values, err := normalizeExternalVariables(s.program, vars)
	if err != nil {
		return err
	}
	s.externalValues = values
	s.externalErr = nil
	return nil
}

type externalValue = compiledGlobalValue

func normalizeExternalVariables(program *CompiledProgram, vars map[string]any) (map[string]externalValue, error) {
	if program != nil && program.preparationErr != nil {
		return nil, program.preparationErr
	}
	if len(vars) == 0 {
		return nil, nil
	}

	declared := declaredExternalVariables(program)
	values := make(map[string]externalValue, len(vars))
	for name, raw := range vars {
		if !declared[name] {
			return nil, fmt.Errorf("external variable %q is not declared", name)
		}
		value, err := normalizeExternalValue(raw)
		if err != nil {
			return nil, fmt.Errorf("external variable %q: %w", name, err)
		}
		values[name] = value
	}
	return values, nil
}

func declaredExternalVariables(program *CompiledProgram) map[string]bool {
	declared := make(map[string]bool)
	if program == nil {
		return declared
	}
	for _, rule := range program.Rules {
		for name := range rule.ExternalSlots {
			declared[name] = true
		}
	}
	return declared
}

func normalizeExternalValue(value any) (externalValue, error) {
	switch v := value.(type) {
	case bool:
		if v {
			return externalValue{valueType: ValueTypeInt, intVal: 1}, nil
		}
		return externalValue{valueType: ValueTypeInt, intVal: 0}, nil
	case int:
		return externalValue{valueType: ValueTypeInt, intVal: int64(v)}, nil
	case int8:
		return externalValue{valueType: ValueTypeInt, intVal: int64(v)}, nil
	case int16:
		return externalValue{valueType: ValueTypeInt, intVal: int64(v)}, nil
	case int32:
		return externalValue{valueType: ValueTypeInt, intVal: int64(v)}, nil
	case int64:
		return externalValue{valueType: ValueTypeInt, intVal: v}, nil
	case uint:
		return normalizeExternalUint(uint64(v))
	case uint8:
		return normalizeExternalUint(uint64(v))
	case uint16:
		return normalizeExternalUint(uint64(v))
	case uint32:
		return normalizeExternalUint(uint64(v))
	case uint64:
		return normalizeExternalUint(v)
	case float32:
		return externalValue{valueType: ValueTypeDouble, doubleVal: float64(v)}, nil
	case float64:
		return externalValue{valueType: ValueTypeDouble, doubleVal: v}, nil
	case string:
		return externalValue{valueType: ValueTypeString, stringVal: v}, nil
	default:
		return externalValue{}, fmt.Errorf("unsupported value type %T", value)
	}
}

func normalizeExternalUint(value uint64) (externalValue, error) {
	if value > math.MaxInt64 {
		return externalValue{}, fmt.Errorf("unsigned integer %d exceeds int64 range", value)
	}
	return externalValue{valueType: ValueTypeInt, intVal: int64(value)}, nil
}

func cloneExternalValues(values map[string]externalValue) map[string]externalValue {
	if len(values) == 0 {
		return nil
	}
	cloned := make(map[string]externalValue, len(values))
	maps.Copy(cloned, values)
	return cloned
}
