package compiler

import (
	"errors"

	"github.com/cawalch/go-yara/ast"
	"github.com/cawalch/go-yara/token"
)

// compileRuleSet reduces explicit rule references to a count on the VM stack.
// Rule results are already 0 or 1. Using normal rule operands keeps dependency
// tracking and saved programs compatible with direct references.
func (cc *conditionCompiler) compileRuleSet(expr *ast.OfExpression) error {
	if expr.InRange != nil || expr.AtOffset != nil {
		return errors.New("rule sets do not support offset or range constraints")
	}
	total, err := cc.compileRuleSum(expr.Strings)
	if err != nil {
		return err
	}
	line, col := expr.Pos.Line, expr.Pos.Column
	switch count := expr.Count.(type) {
	case *ast.Identifier:
		switch count.Name {
		case QuantifierAny:
			cc.emitter.EmitPush(1, line, col)
			cc.emitter.EmitOpcode(OpIntGe, line, col)
			return nil
		case QuantifierNone:
			cc.emitter.EmitOpcode(OpNot, line, col)
			return nil
		case QuantifierAll:
			cc.emitter.EmitPush(total, line, col)
			cc.emitter.EmitOpcode(OpIntEq, line, col)
			return nil
		}
	case *ast.PercentExpression:
		// Divide the bounded numerator first. The threshold can be a runtime
		// integer, and multiplying it by the number of rules could overflow.
		cc.emitter.EmitPush(100, line, col)
		cc.emitter.EmitOpcode(OpIntMul, line, col)
		cc.emitter.EmitPush(total, line, col)
		cc.emitter.EmitOpcode(OpIntDiv, line, col)
		if err := cc.compileExpression(count.Value); err != nil {
			return err
		}
		cc.emitter.EmitOpcode(OpIntGe, line, col)
		return nil
	}
	if err := cc.compileExpression(expr.Count); err != nil {
		return err
	}
	if n, ok := evaluateConstantInt(expr.Count); ok {
		op := Opcode(OpIntGe)
		if n == 0 {
			op = OpIntEq
		}
		cc.emitter.EmitOpcode(op, line, col)
		return nil
	}

	// A dynamic zero means none. An undefined threshold means all. These
	// two falsy cases require equality against 0 or total respectively.
	nonzero := cc.emitter.EmitJump(jumpConfig{Opcode: OpJtrue, Line: line, Pos: col})
	cc.emitter.EmitOpcode(OpDefined, line, col)
	cc.emitter.EmitOpcode(OpNot, line, col)
	cc.emitter.EmitPush(total, line, col)
	cc.emitter.EmitOpcode(OpIntMul, line, col)
	cc.emitter.EmitOpcode(OpIntEq, line, col)
	cc.emitter.EmitPush(0, line, col)
	done := cc.emitter.EmitJump(jumpConfig{Opcode: OpJzP, Line: line, Pos: col})
	cc.emitter.SetFixup(nonzero, cc.emitter.GetSize())
	cc.emitter.EmitOpcode(OpIntGe, line, col)
	cc.emitter.SetFixup(done, cc.emitter.GetSize())
	return nil
}

func (cc *conditionCompiler) compileRuleSum(expr ast.Expression) (uint64, error) {
	switch e := expr.(type) {
	case *ast.Identifier:
		return 1, cc.compileRuleReference(e.Name, e.Pos.Line, e.Pos.Column)
	case *ast.BinaryOp:
		if e.Op == token.COMMA {
			left, err := cc.compileRuleSum(e.Left)
			if err != nil {
				return 0, err
			}
			right, err := cc.compileRuleSum(e.Right)
			if err != nil {
				return 0, err
			}
			cc.emitter.EmitOpcode(OpIntAdd, e.Pos.Line, e.Pos.Column)
			return left + right, nil
		}
	}
	return 0, errors.New("expected rule names in rule set")
}
