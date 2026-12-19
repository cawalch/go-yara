package compiler

import "slices"

// Large full-alphabet tries otherwise cost 1 KiB per state. Number states
// breadth-first so the root and frequently visited shallow states use direct
// rows. Deeper rows share unchanged 16-byte ranges with their failure state.
// Both lookups have bounded cost, even for long repeated suffixes.
type blockedTransitions struct {
	preferred []preferredEdge
	hot       int
	blocks    []int32
	rows      [][16]int32
}

// Most deep trie nodes have only one outgoing edge. Keeping it next to
// the other preferred edges avoids two dependent loads per byte when
// scanning long matching strings. Other bytes use the complete closed row.
type preferredEdge struct {
	target int32
	label  byte
}

func (t *blockedTransitions) next(state int32, b byte) int32 {
	if int(state) < t.hot {
		return t.blocks[int(state)*256+int(b)]
	}
	edge := t.preferred[int(state)-t.hot]
	if edge.label == b && edge.target != 0 {
		return edge.target
	}
	block := t.rows[int(state)-t.hot][b>>4]
	return t.blocks[int(block)*16+int(b&15)]
}

func (t *blockedTransitions) clone() *blockedTransitions {
	if t == nil {
		return nil
	}
	return &blockedTransitions{
		hot:       t.hot,
		preferred: slices.Clone(t.preferred),
		blocks:    slices.Clone(t.blocks),
		rows:      slices.Clone(t.rows),
	}
}

type blockedBuilder struct {
	// The queue index is the final state ID. A nocase trie node reached
	// with distinct failure targets needs one state per distinct target.
	queue  []acCloneKey
	first  []int32
	clones map[acCloneKey]int32
}

func (w *blockedBuilder) state(orig, fail int32) int32 {
	key := acCloneKey{orig: orig, fail: fail}
	id := w.first[orig]
	if id == 0 {
		id = mustACIndex(len(w.queue))
		w.first[orig] = id
	} else {
		if w.queue[id].fail == fail {
			return id
		}
		if clone, ok := w.clones[key]; ok {
			return clone
		}
		id = mustACIndex(len(w.queue))
		w.clones[key] = id
	}
	w.queue = append(w.queue, key)
	return id
}

// inherit initializes a row from its already completed failure row.
func (t *blockedTransitions) inherit(state int, fail int32) {
	if state < t.hot {
		copy(t.blocks[state*256:(state+1)*256], t.blocks[int(fail)*256:])
		return
	}
	var row [16]int32
	if int(fail) < t.hot {
		for i := range row {
			row[i] = fail*16 + int32(i)
		}
	} else {
		row = t.rows[int(fail)-t.hot]
	}
	t.rows = append(t.rows, row)
	t.preferred = append(t.preferred, preferredEdge{})
}

func buildBlockedTransitions(b *sparseBuildState, hot int) *blockedTransitions {
	ac := b.ac
	capacity := b.numStates
	if ac.needsRootChildClone() {
		capacity += capacity / 4
	}
	w := blockedBuilder{
		queue:  make([]acCloneKey, 1, capacity),
		first:  make([]int32, b.numStates),
		clones: make(map[acCloneKey]int32),
	}
	t := &blockedTransitions{
		hot:       hot,
		preferred: make([]preferredEdge, 0, capacity-hot),
		blocks:    make([]int32, hot*256, hot*256+16*(capacity-hot)),
		rows:      make([][16]int32, 0, capacity-hot),
	}
	b.initRootOutput()
	for i, orig := range ac.trieRoot {
		if orig >= 0 {
			t.blocks[i] = w.state(orig, 0)
		}
	}
	for id := 1; id < len(w.queue); id++ {
		key := w.queue[id]
		node := ac.trieStates[key.orig]
		if id >= len(b.hasOutput) {
			b.appendClonedOutput()
		}
		b.mergeNodeOutputs(mustACIndex(id), key.fail, node)
		t.inherit(id, key.fail)
		// All inherited blocks precede this row's first private block.
		start := len(t.blocks) / 16
		for e := node.firstEdge; e != -1; e = ac.trieEdges[e].next {
			edge := ac.trieEdges[e]
			next := w.state(edge.to, t.next(key.fail, edge.b))
			hi, lo := edge.b>>4, edge.b&15
			block := id*16 + int(hi)
			if id >= hot {
				t.preferred[id-hot] = preferredEdge{next, edge.b}
				row := &t.rows[id-hot]
				if int(row[hi]) < start {
					off := int(row[hi]) * 16
					t.blocks = append(t.blocks, t.blocks[off:off+16]...)
					row[hi] = mustACIndex(len(t.blocks)/16 - 1)
				}
				block = int(row[hi])
			}
			t.blocks[block*16+int(lo)] = next
		}
	}
	b.numStates = len(w.queue)
	return t
}

func (ac *acAutomaton) searchBlocked(data []byte, done <-chan struct{}, yield func(acMatch) bool) {
	var state int32
	t := ac.blocked
	for start := 0; start < len(data); start += scanCancellationInterval {
		if scanCanceled(done) {
			return
		}
		end := min(start+scanCancellationInterval, len(data))
		for i, b := range data[start:end] {
			state = t.next(state, b)
			if ac.hasOutput[state] && !ac.yieldMatchesWithCancel(state, start+i, yield, done) {
				return
			}
		}
	}
}
