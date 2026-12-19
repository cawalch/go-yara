package regex

import (
	"encoding/binary"
	"math/bits"
)

// Boolean searches need only reachability, not thread priority or endpoints.
// For small programs each bit denotes a bytecode PC. A consuming PC's successor
// is its entire epsilon closure, computed once per search. These masks are
// local to the call so mutable bytecode and reused batches cannot stale them.
type bitSearch struct {
	next   [64]uint64
	accept uint64
}

// closure follows splits and jumps until only consuming and accepting PCs
// remain. A visited bit breaks nullable loops. Assertions need the current
// input position, so leave those programs to the ordered VM.
func (b *bitSearch) closure(code []byte, start int) (uint64, bool) {
	var seen, out uint64
	pending := uint64(1) << start
	for pending != 0 {
		pc := bits.TrailingZeros64(pending)
		bit := uint64(1) << pc
		pending &^= bit
		seen |= bit
		op := code[pc]
		switch op {
		case OpSplitA, OpSplitB, OpJump:
			if len(code)-pc < 3 {
				return 0, false
			}
			rel := int(int16(binary.LittleEndian.Uint16(code[pc+1:]))) //checkednarrow:ignore signed bytecode displacement
			target := pc + rel
			if target < 0 || target >= len(code) {
				return 0, false
			}
			pending |= uint64(1) << target
			if op != OpJump && pc+3 < len(code) {
				pending |= uint64(1) << (pc + 3)
			}
			pending &^= seen
		case OpMatch:
			b.accept |= bit
			out |= bit
		default:
			if op >= OpMatchAtEnd || instructionWidth[op] == 0 {
				return 0, false
			}
			out |= bit
		}
	}
	return out, true
}

// prepare visits only reachable instructions, never operand bytes.
func (b *bitSearch) prepare(code []byte) (uint64, bool) {
	start, ok := b.closure(code, 0)
	if !ok {
		return 0, false
	}
	var seen uint64
	for pending := start &^ b.accept; pending != 0; {
		pc := bits.TrailingZeros64(pending)
		seen |= uint64(1) << pc
		next := pc + int(instructionWidth[code[pc]])
		if next >= len(code) {
			return 0, false
		}
		mask, valid := b.closure(code, next)
		if !valid {
			return 0, false
		}
		b.next[pc] = mask
		pending = (pending | mask) &^ (seen | b.accept)
	}
	return start, true
}

//nolint:revive // input, code, flags and cancellation mirror ExecWithCancel
func searchBits(code, input []byte, flags Flags, done <-chan struct{}) (matched, handled bool) {
	var b bitSearch
	start, ok := b.prepare(code)
	if !ok || start&b.accept != 0 {
		return ok, ok
	}
	dotAll, noCase := flags&FlagsDotAll != 0, flags&FlagsNoCase != 0
	cur := start
	for i, ch := range input {
		if done != nil && i&(vmCancellationInterval-1) == 0 && vmCanceled(done) {
			return false, true
		}
		// Inject every start, collapsing all overlapping paths with OR.
		next := start
		for cur != 0 {
			pc := bits.TrailingZeros64(cur)
			cur &= cur - 1
			if code[pc] == OpLiteral && !noCase {
				if code[pc+1] == ch {
					next |= b.next[pc]
				}
				continue
			}
			if _, match := consumeInstruction(code, pc, ch, dotAll, noCase); match {
				next |= b.next[pc]
			}
		}
		if next&b.accept != 0 {
			return true, true
		}
		cur = next
	}
	return false, true
}
