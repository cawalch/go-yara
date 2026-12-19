package regex

import (
	"context"
	"encoding/binary"
)

// Exec runs the Thompson VM for the given bytecode on input.
// - If FlagsScan is set, it searches from every start position (scan semantics).
// - Otherwise it attempts only from position 0 (anchored semantics).
// Other flags like DOT_ALL and NO_CASE are honored by the VM.
func Exec(code, input []byte, flags Flags) bool {
	matched, _ := ExecWithCancel(code, input, flags, nil)
	return matched
}

// ExecWithCancel returns context.Canceled if done closes during matching.
//
//nolint:revive // cancellation signal accompanies the existing VM arguments
func ExecWithCancel(code, input []byte, flags Flags, done <-chan struct{}) (bool, error) {
	return execBatchWithCancel(nil, code, input, flags, done)
}

// ExecBatchWithCancel executes code against input using bs (when non-nil) to
// avoid sync.Pool VM state lookups across repeated calls.
//
//nolint:revive // argument-limit: cancellation signal accompanies the existing VM arguments
func ExecBatchWithCancel(bs *VMBatch, code, input []byte, flags Flags, done <-chan struct{}) (bool, error) {
	return execBatchWithCancel(bs, code, input, flags, done)
}

//nolint:revive // argument-limit: shared VM entry point
func execBatchWithCancel(bs *VMBatch, code, input []byte, flags Flags, done <-chan struct{}) (bool, error) {
	if vmCanceled(done) {
		return false, context.Canceled
	}
	if len(code) == 0 {
		return false, nil
	}
	scan := flags&FlagsScan != 0 && code[0] != OpMatchAtStart
	// Amortize bitset setup over longer unanchored searches.
	if scan && len(code) <= 64 && len(input) >= 256 && flags&(FlagsWide|FlagsFullwordEnd) == 0 {
		matched, handled := searchBits(code, input, flags, done)
		// As on the ordered path, end the preceding batch reuse scope.
		if handled && bs != nil {
			bs.Prepare(len(code))
		}
		if vmCanceled(done) {
			return false, context.Canceled
		}
		if handled {
			return matched, nil
		}
	}
	lastStart := 0
	if scan && flags&FlagsWide != 0 && len(input) > 0 {
		lastStart = 1 // Search both wide alignments, including odd byte offsets.
	}
	for start := 0; start <= lastStart; start++ {
		var matched bool
		if bs != nil {
			bs.Prepare(len(code))
			var nextGen uint32
			matched, _, nextGen = runMatchWithState(bs.st, bs.gen, code, input, flags, start, 0, done, scan)
			bs.st.gen = nextGen
			bs.gen = nextGen
		} else {
			matched, _ = runMatch(code, input, flags, start, done, scan)
		}
		if vmCanceled(done) {
			return false, context.Canceled
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}

func vmCanceled(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}

const vmCancellationInterval = 4096

// ExecMatch behaves like Exec but also returns the [start,end) byte range of the
// first match found. If no match is found it returns (false, -1, -1).
func ExecMatch(code, input []byte, flags Flags) (matched bool, start, end int) {
	if len(code) == 0 {
		return false, -1, -1
	}
	if (flags & FlagsScan) != 0 {
		for start = 0; start <= len(input); start++ { //nolint:intrange // keeping traditional for loop for compatibility
			if matched, end = runAtMatch(code, input, flags, start, nil); matched {
				return true, start, end
			}
		}
		return false, -1, -1
	}
	if matched, end = runAtMatch(code, input, flags, 0, nil); matched {
		return true, 0, end
	}
	return false, -1, -1
}

// ExecMatchBatch is like ExecMatch but uses a pre-pinned vmBatchState
// to avoid sync.Pool Get/Put overhead. The match is anchored at `start`.
// Returns (matched, relativeStart, relativeEnd) where positions are relative
// to the slice beginning at `start`.
//
//nolint:revive // argument-limit: performance-critical VM entry point
func ExecMatchBatch(bs *VMBatch, code, input []byte, flags Flags, start int) (matched bool, startOff, endOff int) {
	matched, startOff, endOff, _ = ExecMatchBatchWithCancel(bs, code, input, flags, start, nil)
	return
}

// ExecMatchBatchWithCancel supports cancellation and a nil (temporary) batch.
//
//nolint:revive // cancellation signal accompanies the existing VM arguments
func ExecMatchBatchWithCancel(bs *VMBatch, code, input []byte, flags Flags, start int, done <-chan struct{}) (bool, int, int, error) {
	return execMatchBatchWithCancel(bs, code, input, flags, start, 0, done)
}

// ExecMatchBatchBoundedWithCancel is like ExecMatchBatchWithCancel, but caps
// the maximum consumed match span at maxSpan bytes (when maxSpan > 0) while
// preserving the full input slice so zero-width assertions ($, \b, \B) and
// fullword checks see real trailing bytes rather than a synthetic EOF.
//
//nolint:revive // explicit span bound accompanies the existing VM arguments
func ExecMatchBatchBoundedWithCancel(bs *VMBatch, code, input []byte, flags Flags, start, maxSpan int, done <-chan struct{}) (bool, int, int, error) {
	return execMatchBatchWithCancel(bs, code, input, flags, start, maxSpan, done)
}

//nolint:revive // argument-limit: shared VM entry point
func execMatchBatchWithCancel(bs *VMBatch, code, input []byte, flags Flags, start, maxSpan int, done <-chan struct{}) (bool, int, int, error) {
	if vmCanceled(done) {
		return false, -1, -1, context.Canceled
	}
	if len(code) == 0 || start < 0 || start > len(input) {
		return false, -1, -1, nil
	}
	var matched bool
	var end int
	if bs == nil {
		matched, end = runAtMatchBounded(code, input, flags, start, maxSpan, done)
	} else {
		bs.prepareFailureReuse(code, input, flags)
		gen := bs.gen
		matched, end = runAtMatchBatchBoundedWithCancel(bs, code, input, flags, start, maxSpan, done)
		bs.finishFailureReuse(matched, vmCanceled(done), int64(bs.gen-gen))
	}
	if vmCanceled(done) {
		return false, -1, -1, context.Canceled
	}
	if matched {
		return true, 0, end - start, nil
	}
	return false, -1, -1, nil
}

const (
	charBitWord uint8 = 1 << iota
	charBitSpace
	charBitDigit
)

var charClassTable = func() [256]uint8 {
	var table [256]uint8
	for i := range 256 {
		b := byte(i)
		if isWord(b) {
			table[i] |= charBitWord
		}
		if isSpace(b) {
			table[i] |= charBitSpace
		}
		if isDigit(b) {
			table[i] |= charBitDigit
		}
	}
	return table
}()

func advanceGeneration(visited []uint32, gen uint32) uint32 {
	gen++
	if gen == 0 {
		clear(visited)
		return 1
	}
	return gen
}

type thread struct {
	pc int
}

// consumeInstruction evaluates a single consuming VM opcode at pc against ch.
// Returns the next pc and whether the instruction matched.
//
//nolint:revive // VM hot path keeps instruction inputs explicit
func consumeInstruction(code []byte, pc int, ch byte, dotAll, noCase bool) (int, bool) {
	switch code[pc] {
	case OpLiteral, OpNotLiteral:
		if pc+1 >= len(code) {
			return 0, false
		}
		match := ch == code[pc+1]
		if !match && noCase {
			match = equalNoCase(ch, code[pc+1])
		}
		if code[pc] == OpNotLiteral {
			match = !match
		}
		return pc + 2, match
	case OpMaskedLiteral, OpMaskedNotLiteral:
		if pc+2 >= len(code) {
			return 0, false
		}
		match := ch&code[pc+2] == code[pc+1]&code[pc+2]
		if code[pc] == OpMaskedNotLiteral {
			match = !match
		}
		return pc + 3, match
	case OpAny:
		return pc + 1, dotAll || ch != '\n'
	case OpClass:
		if pc+33 >= len(code) {
			return 0, false
		}
		match := checkBitmapMembership(code, pc+1, ch, noCase)
		if code[pc+33] != 0 {
			match = !match
		}
		return pc + 34, match
	case OpWordChar:
		return pc + 1, charClassTable[ch]&charBitWord != 0
	case OpNonWordChar:
		return pc + 1, charClassTable[ch]&charBitWord == 0
	case OpSpace:
		return pc + 1, charClassTable[ch]&charBitSpace != 0
	case OpNonSpace:
		return pc + 1, charClassTable[ch]&charBitSpace == 0
	case OpDigit:
		return pc + 1, charClassTable[ch]&charBitDigit != 0
	case OpNonDigit:
		return pc + 1, charClassTable[ch]&charBitDigit == 0
	default:
		return 0, false
	}
}

// checkBitmapMembership checks if a byte is in the bitmap, with optional case-insensitive matching
//
//nolint:revive // argument-limit: performance-critical VM hot path
func checkBitmapMembership(code []byte, bmStart int, ch byte, noCase bool) bool {
	inBitmap := func(b byte) bool {
		idx := int(b) / 8
		bit := byte(1 << (int(b) % 8))
		return bmStart+idx < len(code) && (code[bmStart+idx]&bit) != 0
	}

	inSet := inBitmap(ch)
	if noCase {
		lc := toLowerASCII(ch)
		uc := toUpperASCII(ch)
		if lc != ch {
			inSet = inSet || inBitmap(lc)
		}
		if uc != ch && uc != lc {
			inSet = inSet || inBitmap(uc)
		}
	}
	return inSet
}

// newVMStep shares consuming transitions while the drivers retain their local
// thread buffers and state lifetimes. It is inlined at both call sites.
//
//nolint:revive // the once-per-attempt factory binds the VM's existing buffers
func newVMStep(code, s []byte, flags Flags, visited []uint32, cur, next *[]thread, gen *uint32, bestEnd *int) func(int, byte, int) {
	dotAll := flags&FlagsDotAll != 0
	noCase := flags&FlagsNoCase != 0
	return func(pos int, ch byte, advance int) {
		*next = (*next)[:0]
		// One generation identifies the full closure for this input position,
		// deduplicating paths reached from different threads.
		(*gen)++
		if *gen == 0 {
			clear(visited)
			*gen = 1
		}
		for _, t := range *cur {
			pc := t.pc
			if pc < 0 || pc >= len(code) {
				continue
			}
			nextPC, ok := consumeInstruction(code, pc, ch, dotAll, noCase)
			if !ok {
				continue
			}
			if addThread(code, s, next, nextPC, pos+advance, visited, *gen, flags) {
				if pos+advance > *bestEnd {
					*bestEnd = pos + advance
				}
				if flags&FlagsExhaustive == 0 {
					break
				}
			}
		}
	}
}

//nolint:revive // VM arguments shared with the batch entry point
func runAtMatch(code, s []byte, flags Flags, start int, done <-chan struct{}) (bool, int) {
	return runMatchBounded(code, s, flags, start, 0, done, false)
}

//nolint:revive // VM arguments shared with the bounded batch entry point
func runAtMatchBounded(code, s []byte, flags Flags, start, maxSpan int, done <-chan struct{}) (bool, int) {
	return runMatchBounded(code, s, flags, start, maxSpan, done, false)
}

func runMatch(code, s []byte, flags Flags, start int, done <-chan struct{}, scan bool) (matched bool, length int) { //nolint:cyclop,revive,maintidx,nakedret // performance-critical VM dispatch
	return runMatchBounded(code, s, flags, start, 0, done, scan)
}

func runMatchBounded(code, s []byte, flags Flags, start, maxSpan int, done <-chan struct{}, scan bool) (matched bool, length int) { //nolint:cyclop,revive,maintidx,nakedret // performance-critical VM dispatch
	st, gen := getVMState(len(code))
	matched, length, nextGen := runMatchWithState(st, gen, code, s, flags, start, maxSpan, done, scan)
	st.gen = nextGen
	putVMState(st)
	return matched, length
}

func boundedInputLimit(s []byte, start, maxSpan int) int {
	limit := len(s)
	if maxSpan > 0 && maxSpan < limit-start {
		limit = start + maxSpan
	}
	return limit
}

//nolint:cyclop,revive,maintidx,nakedret // performance-critical VM dispatch
func runMatchWithState(st *vmState, gen uint32, code, s []byte, flags Flags, start, maxSpan int, done <-chan struct{}, scan bool) (matched bool, length int, nextGen uint32) {
	wide := (flags & FlagsWide) != 0

	// Reuse caller-supplied buffers: visited (generation counter), cur, next thread slices.
	visited := st.visited[:len(code)]
	cur := st.cur[:0]
	next := st.next[:0]

	// Track the accepting endpoint while surviving continuations run.
	bestEnd := -1

	// Epsilon/assertion closure at the start position.
	if addThread(code, s, &cur, 0, start, visited, gen, flags) {
		// MATCH reachable without consuming; end at current position.
		bestEnd = start
	}

	step := newVMStep(code, s, flags, visited, &cur, &next, &gen, &bestEnd)

	advance := 1
	if wide {
		advance = 2
	}
	limit := boundedInputLimit(s, start, maxSpan)
	exhausted := false
	pos := start
	for ; pos < limit; pos += advance {
		if done != nil && (pos-start)&(vmCancellationInterval-1) == 0 && vmCanceled(done) {
			exhausted = true
			break
		}
		// Merge new starts into the current closure: each state runs once per position.
		if scan && addThread(code, s, &cur, 0, pos, visited, gen, flags) {
			bestEnd = pos
		}
		if (scan && bestEnd >= 0) || pos+advance > limit {
			break
		}
		if wide && !isWidePair(s, pos) {
			cur = cur[:0]
			if scan {
				gen = advanceGeneration(visited, gen)
				continue
			}
			if checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
				exhausted = true
				break
			}
			continue
		}
		if !scan && !wide && len(cur) == 1 {
			if fastForwardGreedyTerminalLoop(code, &cur, s[:limit], &pos, flags, &bestEnd, done) {
				if checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
					exhausted = true
					break
				}
				continue
			}
		}
		step(pos, s[pos], advance)
		cur, next = next, cur
		if !scan && (flags&FlagsGreedy) == 0 && bestEnd >= 0 {
			matched, length = true, bestEnd
			exhausted = true
			break
		}
		if !scan && checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
			exhausted = true
			break
		}
	}

	if !exhausted && scan && bestEnd < 0 && pos == limit {
		if addThread(code, s, &cur, 0, pos, visited, gen, flags) {
			bestEnd = pos
		}
	}

	// Restore buffers on both exhaustion and end of input.
	st.cur = cur[:0]
	st.next = next[:0]
	if exhausted {
		return matched, length, gen
	}
	if bestEnd >= 0 {
		return true, bestEnd, gen
	}
	return false, 0, gen
}

// runAtMatchBatch is like runAtMatch but uses a pre-pinned VMBatch
// to avoid sync.Pool Get/Put overhead. Use when calling runAtMatch
// thousands of times in a tight loop (e.g., addRegexMatches).
func runAtMatchBatchWithCancel(bs *VMBatch, code, s []byte, flags Flags, start int, done <-chan struct{}) (matched bool, length int) { //nolint:revive // argument-limit: performance-critical VM hot path
	return runAtMatchBatchBoundedWithCancel(bs, code, s, flags, start, 0, done)
}

func runAtMatchBatchBoundedWithCancel(bs *VMBatch, code, s []byte, flags Flags, start, maxSpan int, done <-chan struct{}) (matched bool, length int) { //nolint:nestif,revive // argument-limit: performance-critical VM hot path; nested wide/ascii loops are intentional for VM dispatch
	wide := (flags & FlagsWide) != 0
	var reuse *failureReuse
	if bs.failure.learning || bs.failure.ready {
		reuse = &bs.failure
	}

	st := bs.st
	codeLen := len(code)
	if cap(st.visited) < codeLen {
		st.visited = make([]uint32, codeLen)
	}
	st.visited = st.visited[:codeLen]
	st.cur = st.cur[:0]
	st.next = st.next[:0]
	gen := bs.gen
	visited := st.visited[:len(code)]
	cur := st.cur
	next := st.next

	bestEnd := -1

	if addThread(code, s, &cur, 0, start, visited, gen, flags) {
		bestEnd = start
	}

	stepFn := newVMStep(code, s, flags, visited, &cur, &next, &gen, &bestEnd)

	limit := boundedInputLimit(s, start, maxSpan)
	var exhausted bool
	if wide { //nolint:nestif // wide/ascii loop dispatch is intentional for VM
		for pos := start; pos+1 < limit; pos += 2 {
			if done != nil && (pos-start)&(vmCancellationInterval-1) == 0 && vmCanceled(done) {
				exhausted = true
				break
			}
			if reuse != nil && reuse.rejects(cur, pos) {
				cur = cur[:0]
				exhausted = checkAndReturnIfExhausted(cur, &matched, &length, bestEnd)
				break
			}
			if !isWidePair(s, pos) {
				cur = cur[:0]
				exhausted = checkAndReturnIfExhausted(cur, &matched, &length, bestEnd)
				break
			}
			stepFn(pos, s[pos], 2)
			cur, next = next, cur
			if (flags&FlagsGreedy) == 0 && bestEnd >= 0 {
				matched, length = true, bestEnd
				exhausted = true
				break
			}
			if checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
				exhausted = true
				break
			}
		}
	} else {
		for pos := start; pos < limit; pos++ {
			if done != nil && (pos-start)&(vmCancellationInterval-1) == 0 && vmCanceled(done) {
				exhausted = true
				break
			}
			if reuse != nil && reuse.rejects(cur, pos) {
				cur = cur[:0]
				exhausted = checkAndReturnIfExhausted(cur, &matched, &length, bestEnd)
				break
			}
			if len(cur) == 1 {
				if fastForwardGreedyTerminalLoop(code, &cur, s[:limit], &pos, flags, &bestEnd, done) {
					if checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
						exhausted = true
						break
					}
					continue
				}
			}
			stepFn(pos, s[pos], 1)
			cur, next = next, cur
			if (flags&FlagsGreedy) == 0 && bestEnd >= 0 {
				matched, length = true, bestEnd
				exhausted = true
				break
			}
			if checkAndReturnIfExhausted(cur, &matched, &length, bestEnd) {
				exhausted = true
				break
			}
		}
	}

	bs.gen = gen + 1
	if bs.gen == 0 {
		clear(st.visited)
		bs.gen = 1
	}
	st.cur = cur[:0]
	st.next = next[:0]
	st.gen = gen
	if exhausted {
		return matched, length
	}

	if bestEnd >= 0 {
		return true, bestEnd
	}
	return false, 0
}

// addThread computes the epsilon/assertion closure from (pc,pos) and appends
// consuming states into list. Returns true if OpMatch is reachable in the
// closure at the given position.
// gen identifies the entries marked in visited for this closure.
func addThread(code, s []byte, list *[]thread, pc, pos int, visited []uint32, gen uint32, flags Flags) bool { //nolint:revive,cyclop // VM closure keeps branch priority and generation marking together.
	// Consuming opcodes precede the assertions, with OpMatch in their midst.
	// A consuming start has no epsilon transitions and needs no worklist.
	if pc >= 0 && pc < len(code) && code[pc] < OpMatchAtEnd && code[pc] != OpMatch {
		if visited[pc] != gen {
			visited[pc] = gen
			*list = append(*list, thread{pc: pc})
		}
		return false
	}
	wide := flags&FlagsWide != 0
	var local [8]int
	pending := local[:0]
	matched := false
	for {
	path:
		for pc >= 0 && pc < len(code) && visited[pc] != gen {
			visited[pc] = gen
			op := code[pc]
			switch op {
			case OpSplitA, OpSplitB, OpJump:
				if pc+2 >= len(code) {
					break path
				}
				rel := int(int16(binary.LittleEndian.Uint16(code[pc+1 : pc+3]))) //checkednarrow:ignore bytecode encodes a signed relative offset
				first := pc + rel
				if op != OpJump {
					second := pc + 3
					if op == OpSplitA {
						first, second = second, first
					}
					// LIFO preserves the compiler's ordered split without recursion.
					pending = append(pending, second)
				}
				pc = first
			case OpMatchAtStart:
				if pos != 0 {
					break path
				}
				pc++
			case OpMatchAtEnd:
				if pos != len(s) {
					break path
				}
				pc++
			case OpWordBoundary, OpNonWordBoundary:
				boundary := false
				if wide {
					boundary = isWordBoundaryWide(s, pos)
				} else {
					boundary = isWordBoundary(s, pos)
				}
				if boundary != (op == OpWordBoundary) {
					break path
				}
				pc++
			case OpMatch:
				if flags&FlagsFullwordEnd == 0 || fullwordEnd(s, pos, wide) {
					if flags&FlagsExhaustive == 0 {
						return true
					}
					matched = true
				}
				break path
			default:
				*list = append(*list, thread{pc: pc})
				break path
			}
		}
		if len(pending) == 0 {
			return matched
		}
		last := len(pending) - 1
		pc = pending[last]
		pending = pending[:last]
	}
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func toUpperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func equalNoCase(a, b byte) bool { return toLowerASCII(a) == toLowerASCII(b) }

func isWord(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return true
	default:
		return false
	}
}

// Pre-allocated predicate functions to avoid closure allocation in the hot path.
var (
	notWord  = func(b byte) bool { return !isWord(b) }
	notSpace = func(b byte) bool { return !isSpace(b) }
	notDigit = func(b byte) bool { return !isDigit(b) }
)

func isWordBoundary(s []byte, pos int) bool {
	var leftWord, rightWord bool
	if pos > 0 {
		leftWord = isWord(s[pos-1])
	}
	if pos < len(s) {
		rightWord = isWord(s[pos])
	}
	return leftWord != rightWord
}

// In WIDE mode a "character" is two bytes [lo, hi] where hi must be 0x00 for ASCII.
// Word boundaries are computed across 2-byte steps.
func isWordBoundaryWide(s []byte, pos int) bool {
	var leftWord, rightWord bool
	// Left char ends at pos-1; ensure we have a full pair ending at pos-1 => pos>=2 and hi==0
	if pos >= 2 && s[pos-1] == 0 {
		leftWord = isWord(s[pos-2])
	}
	// Right char starts at pos; ensure we have a full pair starting at pos => pos+1 < len and hi==0
	if pos+1 < len(s) && s[pos+1] == 0 {
		rightWord = isWord(s[pos])
	}
	return leftWord != rightWord
}

// Validates that at position pos we have a valid WIDE ASCII pair (hi byte zero).
func isWidePair(s []byte, pos int) bool {
	return pos+1 < len(s) && s[pos+1] == 0
}

// checkAndReturnIfExhausted checks if all threads have died and returns early if so
//
//nolint:revive // argument-limit: performance-critical VM hot path
func checkAndReturnIfExhausted(cur []thread, matched *bool, length *int, bestEnd int) bool {
	if len(cur) == 0 {
		if bestEnd >= 0 {
			*matched, *length = true, bestEnd
		} else {
			*matched, *length = false, 0
		}
		return true
	}
	return false
}

// fullword uses alphanumeric bytes, unlike \b, which also treats '_' as a word byte.
func fullwordEnd(input []byte, end int, wide bool) bool {
	if end >= len(input) {
		return true
	}
	if wide && (end+1 >= len(input) || input[end+1] != 0) {
		return true
	}
	b := input[end]
	return !isWord(b) || b == '_'
}
