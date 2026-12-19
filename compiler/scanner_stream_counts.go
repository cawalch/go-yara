package compiler

// canCountStreamMatches is derived on both compilation and load. Only complete
// assertion programs with no positional queries can discard all spans.
func canCountStreamMatches(rule *CompiledRule) bool {
	if len(rule.assertionProgram) == 0 || len(rule.Bytecode) == 0 || Opcode(rule.Bytecode[0]) != OpEvalAssertions ||
		len(rule.HexPatterns) != 0 || len(rule.RegexPatterns) != 0 || rule.automaton == nil ||
		len(rule.CaptureBindings) != 0 || len(rule.EvidencePlans) != 0 {
		return false
	}
	found := false
	for _, node := range rule.assertionProgram {
		switch node.Op {
		case OpAssertStringCount:
			found = true
		case OpAnd, OpOr, OpNot, OpAssertUint16Eq, OpAssertUint32Eq, OpAssertFilesize, OpAssertExternal:
		default:
			return false
		}
	}
	// A fixed width per identifier gives each start exactly one owning
	// window by end offset. Mixed ASCII/wide widths need cross-window dedup.
	for _, info := range rule.automaton.strings {
		if info.Length <= 0 || info.Length != len(rule.TextPatterns[info.Identifier]) {
			return false
		}
	}
	return found
}

// Profiles and match budgets use the individual spans. Fast scans already
// retain at most one span per identifier for presence-only conditions.
func (s *Scanner) useStreamCounts(rule *CompiledRule) bool {
	return rule.streamCountOnly && s.omitMatches && s.matchBudgets == nil &&
		(!s.fastScan || !rule.FastScanSafe) && s.hookMask&(hookBitRuleProfile|hookBitTelemetry) == 0
}

// Count only settled matches after per-window normalization, including
// when the reader stops early.
func (window streamMatchWindow) ownedSpanCount(spans []matchSpan, horizon int) int {
	var count int
	for _, span := range spans {
		if window.owns(span, horizon) {
			count++
		}
	}
	return count
}

func (acc *streamAccumulator) addCount(rule, id string, count int64) {
	if count == 0 {
		return
	}
	if acc.counts == nil {
		acc.counts = make(map[string]map[string]int64)
	}
	if acc.counts[rule] == nil {
		acc.counts[rule] = make(map[string]int64)
	}
	acc.counts[rule][id] += count
}

func (acc *streamAccumulator) populateRule(ctx *MatchContext, name string) {
	ctx.streamCounts = acc.counts[name]
	for id, spans := range acc.accumulatedSpans[name] {
		for _, sp := range spans {
			ctx.addMatchSpan(id, sp)
		}
	}
	ctx.normalizeMatches()
}
