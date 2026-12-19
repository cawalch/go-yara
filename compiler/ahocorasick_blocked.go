package compiler

import "slices"

// Large full-alphabet tries otherwise cost 1 KiB per state. Number states
// breadth-first so the root and frequently visited shallow states use direct
// rows. Deeper rows share unchanged 16-byte ranges with their failure state.
// Both lookups have bounded cost, even for long repeated suffixes.
type blockedTransitions struct {
	edges  []blockedEdge
	hot    int
	blocks []int32
	rows   [][16]int32
}

// A deep state stores one edge inline. Its remaining transitions come
// from either a direct state (encoded as the complement of its offset) or a shared
// block row. Label 256 denotes an empty inline slot.
type blockedEdge struct {
	target   int32
	row      int32
	label    uint16
	complete bool // during construction, row includes every outgoing edge
}

func (t *blockedTransitions) next(state int32, b byte) int32 {
	if int(state) < t.hot {
		return t.blocks[int(state)*256+int(b)]
	}
	edge := t.edges[int(state)-t.hot]
	if edge.label == uint16(b) {
		return edge.target
	}
	if edge.row < 0 {
		return t.blocks[int(^edge.row)+int(b)]
	}
	block := t.rows[edge.row][b>>4]
	return t.blocks[int(block)*16+int(b&15)]
}

func (t *blockedTransitions) clone() *blockedTransitions {
	if t == nil {
		return nil
	}
	return &blockedTransitions{
		hot:    t.hot,
		edges:  slices.Clone(t.edges),
		blocks: slices.Clone(t.blocks),
		rows:   slices.Clone(t.rows),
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

// materialize creates a private row for a branch or a failure target.
// Its inherited row is already complete, so no failure chain is traversed.
func (t *blockedTransitions) materialize(edge *blockedEdge) {
	var row [16]int32
	if edge.row < 0 {
		for i := range row {
			row[i] = (^edge.row)/16 + int32(i)
		}
	} else {
		row = t.rows[edge.row]
	}
	edge.row = mustACIndex(len(t.rows))
	t.rows = append(t.rows, row)
}

// Only states used as failure targets need their inline edge in a
// shareable row. Publish the complete row once and reuse it thereafter.
func (t *blockedTransitions) fallback(fail int32, override uint16) int32 {
	if int(fail) < t.hot {
		return ^(fail * 256)
	}
	edge := &t.edges[int(fail)-t.hot]
	// An outgoing edge with the same label shadows the only change
	// missing from this row. This keeps repeated runs inline at every depth.
	if !edge.complete && edge.label != override {
		t.materialize(edge)
		t.set(*edge, len(t.blocks)/16)
		edge.complete = true
	}
	return edge.row
}

func (t *blockedTransitions) set(edge blockedEdge, start int) {
	block := &t.rows[edge.row][edge.label>>4]
	if int(*block) < start {
		off := int(*block) * 16
		*block = mustACIndex(len(t.blocks) / 16)
		t.blocks = append(t.blocks, t.blocks[off:off+16]...)
	}
	t.blocks[int(*block)*16+int(edge.label&15)] = edge.target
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
	// Reserve for branching nodes and shared suffixes only. Single-edge
	// paths need no private blocks unless another state falls back to them.
	t := &blockedTransitions{
		hot:    hot,
		edges:  make([]blockedEdge, 0, capacity-hot),
		blocks: make([]int32, hot*256, hot*256+16*((capacity-hot)/4)),
		rows:   make([][16]int32, 0, (capacity-hot)/6),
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
		if id < hot {
			copy(t.blocks[id*256:(id+1)*256], t.blocks[int(key.fail)*256:])
		} else {
			edge := blockedEdge{label: 256, complete: node.firstEdge < 0}
			if node.firstEdge >= 0 {
				edge.label = uint16(ac.trieEdges[node.firstEdge].b)
			}
			edge.row = t.fallback(key.fail, edge.label)
			if e := node.firstEdge; e >= 0 && ac.trieEdges[e].next >= 0 {
				edge.complete = true
				t.materialize(&edge)
			}
			t.edges = append(t.edges, edge)
		}
		// All inherited blocks precede this row's first private block.
		start := len(t.blocks) / 16
		for e := node.firstEdge; e != -1; e = ac.trieEdges[e].next {
			edge := ac.trieEdges[e]
			next := w.state(edge.to, t.next(key.fail, edge.b))
			if id < hot {
				t.blocks[id*256+int(edge.b)] = next
			} else {
				t.edges[id-hot].label = uint16(edge.b)
				t.edges[id-hot].target = next
				if t.edges[id-hot].complete {
					t.set(t.edges[id-hot], start)
				}
			}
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
