package compiler

import (
	"context"
	"maps"
	"slices"
)

type publicRuleMaterialization struct {
	data    []byte
	matches map[string][]Match
	base    int64
}

func newPublicRuleMatch(
	rule *CompiledRule,
	matches map[string][]Match,
	evidence map[string][]EvidenceFinding,
) RuleMatch {
	var tags []string
	if len(rule.Tags) > 0 {
		tags = slices.Clone(rule.Tags)
	}
	var meta map[string]any
	if len(rule.Meta) > 0 {
		meta = maps.Clone(rule.Meta)
	}
	return RuleMatch{
		Rule:     rule.Name,
		Tags:     tags,
		Meta:     meta,
		Matches:  matches,
		Evidence: evidence,
	}
}

func (s *Scanner) materializeMatchingRules(
	ctx context.Context,
	data []byte,
	evaluation publicRuleEvaluation,
) ([]RuleMatch, error) {
	if !evaluation.allGlobalMatched || len(s.matchedRuleIndices) == 0 {
		return nil, ctx.Err()
	}

	matchBase := int64(0)
	if s.blockScan {
		matchBase = s.blockContext[0].Base
	}
	result := make([]RuleMatch, 0, len(s.matchedRuleIndices))
	for _, ruleIndex := range s.matchedRuleIndices {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if ruleIndex < 0 || ruleIndex >= len(s.program.Rules) {
			continue
		}
		rule := s.program.Rules[ruleIndex]
		var publicMatches map[string][]Match
		var evidence map[string][]EvidenceFinding
		if !s.omitMatches {
			var err error
			publicMatches, evidence, err = s.extractPublicMatchesAndEvidence(ctx, rule, data, evaluation.scanInput, matchBase)
			if err != nil {
				return nil, err
			}
		}
		ruleMatch := newPublicRuleMatch(rule, publicMatches, evidence)
		if s.hookMask&hookBitMatch != 0 && s.matchHook != nil {
			action := s.matchHook(rule, ruleMatch)
			switch action {
			case MatchActionStopScan:
				result = append(result, ruleMatch)
				return result, nil
			case MatchActionSkipRule:
				continue
			case MatchActionContinue:
			}
		}
		result = append(result, ruleMatch)
	}
	return result, nil
}

//nolint:revive // argument-limit: internal helper coordinates rule match extraction
func (s *Scanner) extractPublicMatchesAndEvidence(
	ctx context.Context,
	rule *CompiledRule,
	data []byte,
	scanInput ruleScanInput,
	matchBase int64,
) (map[string][]Match, map[string][]EvidenceFinding, error) {
	if s.populatedMatchCtxRuleIndex != rule.Index {
		scanInput.booleanMatchOnly = false
		if err := s.populateRuleMatchContext(ctx, rule, scanInput); err != nil {
			return nil, nil, err
		}
	}

	var publicMatches map[string][]Match
	if s.matchCtx.hasSpans() {
		publicMatches = materializeRuleMatchesAt(rule, s.matchCtx, matchBase)
		if publicMatches != nil {
			if err := s.populateMatchEvidenceFrom(ctx, publicRuleMaterialization{
				data:    data,
				matches: publicMatches,
				base:    matchBase,
			}); err != nil {
				return nil, nil, err
			}
		}
	}
	evidence, err := s.populatePublicRuleEvidence(ctx, rule, publicRuleMaterialization{
		data:    data,
		matches: publicMatches,
		base:    matchBase,
	})
	if err != nil {
		return nil, nil, err
	}
	return publicMatches, evidence, nil
}

func (s *Scanner) populatePublicRuleEvidence(
	ctx context.Context,
	rule *CompiledRule,
	materialization publicRuleMaterialization,
) (map[string][]EvidenceFinding, error) {
	if s.evidenceMax <= 0 {
		return nil, nil
	}
	return s.populateRuleEvidence(ctx, rule, materialization.matches, func(match Match) (captureInput, bool) {
		relativeOffset := match.Offset - materialization.base
		if relativeOffset < 0 || match.Length < 0 || relativeOffset > int64(len(materialization.data)) {
			return captureInput{}, false
		}
		end := relativeOffset + int64(match.Length)
		if end < relativeOffset || end > int64(len(materialization.data)) {
			return captureInput{}, false
		}
		return captureInput{
			data:  materialization.data,
			start: int(relativeOffset),
			end:   int(end),
			base:  materialization.base,
		}, true
	})
}

func (s *Scanner) populateMatchEvidence(ctx context.Context, data []byte, matches map[string][]Match) error {
	return s.populateMatchEvidenceFrom(ctx, publicRuleMaterialization{data: data, matches: matches})
}

func (s *Scanner) populateMatchEvidenceFrom(ctx context.Context, materialization publicRuleMaterialization) error {
	if s.matchDataMax <= 0 && !s.matchContextEnabled {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var slab matchByteSlab
	// Bound the extra sizing pass even for rules with many empty matches.
	if n := len(materialization.matches); !s.matchContextEnabled && n > 1 && n <= 64 {
		slab.tail = singleMatchDataBuffer(materialization.matches, s.matchDataMax)
	}
	for _, perStringMatches := range materialization.matches {
		if err := ctx.Err(); err != nil {
			return err
		}
		slab.remaining = len(perStringMatches)
		for i := range perStringMatches {
			if err := ctx.Err(); err != nil {
				return err
			}
			s.populateSingleMatchEvidenceAt(materialization, &perStringMatches[i], &slab)
			slab.remaining--
		}
	}
	return nil
}

// Literal gates and the regex they guard often each match once. Pack their
// owned data into one exact allocation. Leave dense results to the slab grower.
func singleMatchDataBuffer(matches map[string][]Match, limit int) []byte {
	total := 0
	for _, group := range matches {
		if len(group) != 1 {
			return nil
		}
		n := min(group[0].Length, limit)
		if n < 0 || n > matchSlabSize-total {
			return nil
		}
		total += n
	}
	return make([]byte, total)
}

// Keep tiny byte copies together without letting one surviving match pin an
// entire dense scan. Large individual fields get their own exact allocation.
const matchSlabSize = 32 << 10

func matchSlabCapacity(size, remaining int) int {
	if size == 0 || size >= matchSlabSize {
		return size
	}
	return size * min(remaining, matchSlabSize/size)
}

type matchByteSlab struct {
	tail      []byte
	remaining int
}

func (slab *matchByteSlab) clone(src []byte) []byte {
	n := len(src)
	if n == 0 {
		return []byte{}
	}
	if n > len(slab.tail) {
		slab.tail = make([]byte, matchSlabCapacity(n, slab.remaining))
	}
	dst := slab.tail[:n:n] // appending to one field must never overwrite its neighbor
	copy(dst, src)
	slab.tail = slab.tail[n:]
	return dst
}

func (s *Scanner) populateSingleMatchEvidenceAt(
	materialization publicRuleMaterialization, match *Match, slab *matchByteSlab,
) {
	data := materialization.data
	relativeOffset := match.Offset - materialization.base
	if relativeOffset < 0 || match.Length < 0 || relativeOffset > int64(len(data)) {
		return
	}
	endOffset := relativeOffset + int64(match.Length)
	if endOffset < relativeOffset || endOffset > int64(len(data)) {
		return
	}

	start := int(relativeOffset)
	end := int(endOffset)
	if s.matchDataMax > 0 {
		copyLength := match.Length
		if copyLength > s.matchDataMax {
			copyLength = s.matchDataMax
			match.MatchedDataTruncated = true
		}
		match.MatchedData = slab.clone(data[start : start+copyLength])
	}
	if s.matchContextEnabled {
		beforeStart := max(start-s.matchContextBefore, 0)
		afterEnd := end + min(s.matchContextAfter, len(data)-end)
		match.ContextBefore = slab.clone(data[beforeStart:start])
		match.ContextAfter = slab.clone(data[end:afterEnd])
	}
}

func copyBytes(src []byte) []byte {
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func materializeRuleMatchesAt(rule *CompiledRule, ctx *MatchContext, base int64) map[string][]Match {
	if !ctx.hasSpans() {
		return nil
	}
	totalSpans := 0
	validIDs := 0
	ctx.forEachSpanSlice(func(id string, spans []matchSpan) {
		if rule != nil && rule.IsPrivateString(id) {
			return
		}
		totalSpans += len(spans)
		validIDs++
	})
	if totalSpans == 0 {
		return nil
	}
	matches := make(map[string][]Match, validIDs)
	slab := make([]Match, totalSpans)
	ctx.forEachSpanSlice(func(id string, spans []matchSpan) {
		if rule != nil && rule.IsPrivateString(id) {
			return
		}
		n := len(spans)
		dst := slab[:n:n]
		slab = slab[n:]
		for index, span := range spans {
			dst[index] = Match{Pattern: id, Offset: span.Offset, Length: span.Length, Base: base}
		}
		matches[id] = dst
	})
	return matches
}
