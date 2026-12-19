package compiler

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIgnoreInvalidRulesKeepsValidParsedRules(t *testing.T) {
	source := `
rule broken {
    condition:
        true

rule valid {
    condition:
        true
}
`

	if _, err := NewCompiler().CompileSourceWithContext(context.Background(), source); err == nil {
		t.Fatal("strict CompileSourceWithContext() error = nil, want parse failure")
	}

	c := NewCompiler(WithIgnoreInvalidRules(true))
	program, err := c.CompileSourceWithContext(context.Background(), source)
	if err != nil {
		t.Fatalf("resilient CompileSourceWithContext() error = %v", err)
	}
	if got := program.GetRuleCount(); got != 1 {
		t.Fatalf("compiled rule count = %d, want 1; ignored = %+v", got, c.GetIgnoredRules())
	}
	if _, ok := program.GetRuleByName("valid"); !ok {
		t.Fatal("compiled program does not contain valid")
	}
	assertIgnoredRule(t, c.GetIgnoredRules(), "broken", "parsing", "")
	if c.HasErrors() {
		t.Fatalf("successful resilient compilation errors = %v", c.GetErrors())
	}
}

func TestIgnoreInvalidRulesPropagatesDependencies(t *testing.T) {
	source := `
rule bad { condition: missing_identifier }
rule dependent { condition: bad }
rule transitive { condition: dependent }
rule good { condition: true }
`

	c := NewCompiler(WithIgnoreInvalidRules(true))
	program, err := c.CompileSourceWithContext(context.Background(), source)
	if err != nil {
		t.Fatalf("CompileSourceWithContext() error = %v", err)
	}
	if got := program.GetRuleCount(); got != 1 {
		t.Fatalf("compiled rule count = %d, want 1; ignored = %+v", got, c.GetIgnoredRules())
	}
	if _, ok := program.GetRuleByName("good"); !ok {
		t.Fatal("compiled program does not contain good")
	}

	ignored := c.GetIgnoredRules()
	assertIgnoredRule(t, ignored, "bad", "semantic", "")
	assertIgnoredRule(t, ignored, "dependent", "dependency", "bad")
	assertIgnoredRule(t, ignored, "transitive", "dependency", "dependent")
	if got := c.GetStats().RulesCompiled; got != 1 {
		t.Fatalf("RulesCompiled = %d, want 1", got)
	}
}

func TestIgnoreInvalidGlobalRuleOmitsAllRules(t *testing.T) {
	source := `
global rule bad { condition: missing_identifier }
rule otherwise_valid { condition: true }
`

	c := NewCompiler(WithIgnoreInvalidRules(true))
	program, err := c.CompileSourceWithContext(context.Background(), source)
	if err != nil {
		t.Fatalf("CompileSourceWithContext() error = %v", err)
	}
	if got := program.GetRuleCount(); got != 0 {
		t.Fatalf("compiled rule count = %d, want 0", got)
	}
	assertIgnoredRule(t, c.GetIgnoredRules(), "bad", "semantic", "")
	assertIgnoredRule(t, c.GetIgnoredRules(), "otherwise_valid", "dependency", "bad")
}

func TestIgnoreInvalidRulesDoesNotHideProgramErrors(t *testing.T) {
	c := NewCompiler(WithIgnoreInvalidRules(true))
	if _, err := c.CompileSourceWithContext(
		context.Background(),
		`unexpected rule valid { condition: true }`,
	); err == nil {
		t.Fatal("CompileSourceWithContext() error = nil, want program-level parse failure")
	}
}

func TestIgnoreInvalidRulesAppliesToIncludes(t *testing.T) {
	dir := t.TempDir()
	included := filepath.Join(dir, "included.yar")
	main := filepath.Join(dir, "main.yar")
	if err := os.WriteFile(included, []byte(`
rule broken { condition: true
rule included_valid { condition: true }
`), 0o600); err != nil {
		t.Fatalf("write included rule file: %v", err)
	}
	if err := os.WriteFile(main, []byte(`
include "included.yar"
rule main_valid { condition: true }
`), 0o600); err != nil {
		t.Fatalf("write main rule file: %v", err)
	}

	c := NewCompiler(WithIgnoreInvalidRules(true))
	program, err := c.CompileFileWithContext(context.Background(), main)
	if err != nil {
		t.Fatalf("CompileFileWithContext() error = %v", err)
	}
	if got := program.GetRuleCount(); got != 2 {
		t.Fatalf("compiled rule count = %d, want 2; ignored = %+v", got, c.GetIgnoredRules())
	}
	assertIgnoredRule(t, c.GetIgnoredRules(), "broken", "parsing", "")
}

func TestIgnoredRulesResetBetweenCompilations(t *testing.T) {
	c := NewCompiler(WithIgnoreInvalidRules(true))
	if _, err := c.CompileSource(`rule bad { condition: missing_identifier }`); err != nil {
		t.Fatalf("first CompileSource() error = %v", err)
	}
	if len(c.GetIgnoredRules()) != 1 {
		t.Fatalf("first ignored rule count = %d, want 1", len(c.GetIgnoredRules()))
	}

	if _, err := c.CompileSource(`rule good { condition: true }`); err != nil {
		t.Fatalf("second CompileSource() error = %v", err)
	}
	if got := c.GetIgnoredRules(); len(got) != 0 {
		t.Fatalf("second ignored rules = %v, want none", got)
	}
}

//nolint:revive // argument-limit: test assertion helper
func assertIgnoredRule(t *testing.T, ignored []IgnoredRule, name, phase, dependency string) {
	t.Helper()
	for _, rule := range ignored {
		if rule.Rule != name {
			continue
		}
		if rule.Phase != phase || rule.Dependency != dependency {
			t.Fatalf("ignored rule %s = %+v, want phase=%s dependency=%s", name, rule, phase, dependency)
		}
		return
	}
	t.Fatalf("ignored rules = %+v, missing %s", ignored, name)
}

func TestSemanticIgnoredRuleDiagnostics(t *testing.T) {
	source := `rule bad { condition: missing_identifier }
rule good { condition: true }`

	c := NewCompiler(WithIgnoreInvalidRules(true))
	_, err := c.CompileSource(source)
	if err != nil {
		t.Fatalf("CompileSource() unexpected error: %v", err)
	}

	ignored := c.GetIgnoredRules()
	if len(ignored) != 1 {
		t.Fatalf("expected 1 ignored rule, got %d", len(ignored))
	}
	r := ignored[0]
	if r.Rule != "bad" {
		t.Errorf("Rule = %q, want 'bad'", r.Rule)
	}
	if r.Code != "undefined-identifier" {
		t.Errorf("Code = %q, want 'undefined-identifier'", r.Code)
	}
	if r.Line <= 0 || r.Column <= 0 {
		t.Errorf("Line/Column = %d:%d, want positive coordinates", r.Line, r.Column)
	}
}

func TestSemanticCompilationErrorDiagnostics(t *testing.T) {
	source := `rule bad { condition: missing_identifier }`

	c := NewCompiler()
	_, err := c.CompileSource(source)
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	errors := c.GetErrors()
	if len(errors) == 0 {
		t.Fatal("expected compilation errors in stats, got none")
	}
	e := errors[0]
	if e.Phase != "semantic" {
		t.Errorf("Phase = %q, want 'semantic'", e.Phase)
	}
	if e.Code != "undefined-identifier" {
		t.Errorf("Code = %q, want 'undefined-identifier'", e.Code)
	}
	if e.Line <= 0 || e.Column <= 0 {
		t.Errorf("Line/Column = %d:%d, want positive coordinates", e.Line, e.Column)
	}
}

func TestIgnoreInvalidCodegenRecovery(t *testing.T) {
	const bad = `rule bad { strings: $a = { 41 [1] [2] 42 } condition: $a }`
	const first = `
private rule helper { strings: $a = { 61 62 63 } condition: $a }
rule earlier { condition: helper }
rule folded { strings: $a = "abc" condition: $a at 0 or (false and $a) }
`
	const middle = `rule middle { condition: earlier }`
	const last = `rule last { condition: middle }`
	source := first + bad + `
rule dependent { condition: bad }
rule transitive { condition: dependent }
` + middle + `
rule badAgain { strings: $b = { 43 [1] [2] 44 } condition: $b }
` + last
	c := NewCompiler(WithIgnoreInvalidRules(true))
	p, err := c.CompileSourceWithContext(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	ignored := c.GetIgnoredRules()
	if len(ignored) != 4 || ignored[0].Rule != "bad" || ignored[3].Rule != "badAgain" {
		t.Fatalf("ignored = %+v", ignored)
	}
	assertIgnoredRule(t, ignored, "bad", "codegen", "")
	assertIgnoredRule(t, ignored, "dependent", "dependency", "bad")
	assertIgnoredRule(t, ignored, "transitive", "dependency", "dependent")
	if p.GetRuleCount() != 5 {
		t.Fatalf("rules = %d", p.GetRuleCount())
	}
	for i, r := range p.Rules {
		if r.Index != i {
			t.Fatalf("rule %q: index %d, want %d", r.Name, r.Index, i)
		}
	}
	for _, data := range []string{"abc", "zabc", "miss"} {
		result, err := p.Scan([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if result.RuleResults["last"] != (data != "miss") || result.RuleResults["folded"] != (data == "abc") {
			t.Fatalf("input %q: %v", data, result.RuleResults)
		}
	}
	if _, err := p.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	p, err = c.CompileSourceWithContext(t.Context(), first+"global "+bad)
	if err != nil {
		t.Fatal(err)
	}
	if p.GetRuleCount() != 0 {
		t.Fatal("invalid global rule retained earlier rules")
	}
	assertIgnoredRule(t, c.GetIgnoredRules(), "earlier", "dependency", "bad")
}

// Compare recovery with a full codegen pass over the filtered syntax, including
// the identifiers and conditions rewritten by the first compilation attempt.
func TestCodegenRetryMatchesFreshPass(t *testing.T) {
	const source = `
rule stable { strings: $a = { 41 42 43 44 } condition: $a }
rule anonymous { strings: $ = "one" $ = "two" condition: any of them }
rule folded { strings: $a = "xyz" condition: $a at 0 or (false and $a) }
rule reference { condition: later }
rule broken { strings: $a = { 41 [1] [2] 42 } condition: $a }
rule later { condition: stable }
`
	c := NewCompiler(WithIgnoreInvalidRules(true))
	syntax, err := c.compileParseWithContext(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := c.compileCodeGenWithContext(t.Context(), syntax)
	if err != nil {
		t.Fatal(err)
	}
	assertIgnoredRule(t, c.GetIgnoredRules(), "broken", "codegen", "")
	got, err := recovered.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := NewCompiler().compileCodeGenWithContext(t.Context(), syntax)
	if err != nil {
		t.Fatal(err)
	}
	want, err := fresh.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("recovered program differs from fresh code generation")
	}
}
