package compiler

import (
	"context"
	"time"
)

// accumulatedRuleScan evaluates conditions after a reader or block scan has
// collected occurrences. Each source supplies its own normalization and
// materializes public matches only after evaluation.
type accumulatedRuleScan struct {
	scanner       *Scanner
	result        *ScanResult
	header        MatchContext
	profileCounts map[string]windowProfileCounts
}

func (scan *accumulatedRuleScan) evaluate(ctx context.Context, rule *CompiledRule, populate func()) (ruleEvaluation, error) {
	s := scan.scanner
	counts := scan.profileCounts[rule.Name]
	state := ruleProfileState{
		iterations: s.interp.iterations, accumulated: true,
		candidates: counts.candidates, falseCandidates: counts.falseCandidates,
	}
	if s.hookMask&hookBitRuleProfile != 0 {
		state.started = time.Now()
	}
	if !s.streamHeaderConstraintsMatch(ctx, rule, &scan.header) {
		if err := ctx.Err(); err != nil {
			return ruleEvaluation{}, err
		}
		s.recordRuleOutcome(scan.result, rule, false)
		scan.result.PrunedRules = append(scan.result.PrunedRules, rule.Name)
		s.recordPrunedRule(rule, state)
		return ruleEvaluation{pruned: true}, nil
	}

	s.matchCtx.ResetForRule(rule, nil)
	s.matchCtx.moduleCache = &s.moduleCache
	s.matchCtx.assertionResults = s.assertionResults
	s.configureRuleMatchContext(ctx, rule)
	s.matchCtx.Blocks = scan.header.Blocks
	s.matchCtx.FileSize = scan.header.FileSize
	populate()
	state.populated = true

	matched := false
	if s.prefilterDisabled || !rule.RequiresStringMatch || len(s.matchCtx.streamCounts) > 0 || s.matchCtx.hasSpans() {
		if err := s.executeCondition(rule); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ruleEvaluation{}, ctxErr
			}
			return ruleEvaluation{}, err
		}
		matched = s.interp.ruleResultByIndex(rule.Index, rule.Name)
	}
	s.recordRuleOutcome(scan.result, rule, matched)
	if s.hookMask&(hookBitTelemetry|hookBitRuleProfile) != 0 {
		s.recordRuleEvaluatedHooks(rule, matched, state)
	}
	return ruleEvaluation{matched: matched}, nil
}
