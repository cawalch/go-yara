package compiler

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/cawalch/go-yara/ast"
	"github.com/cawalch/go-yara/regex"
)

func deserializeProgram(payload serializedProgram, modules []Module) (*CompiledProgram, error) {
	bindings, err := moduleBindingsForLoad(modules)
	if err != nil {
		return nil, err
	}
	rawSchemas, err := payload.decodeModuleSchemas()
	if err != nil {
		return nil, err
	}
	schemas := make(map[string]*ModuleSchema, len(rawSchemas))
	for _, name := range slices.Sorted(maps.Keys(rawSchemas)) {
		schema := rawSchemas[name]
		if err := validateModuleSchema(schema); err != nil {
			return nil, fmt.Errorf("%w: loading module %s: %w", ErrCorruptProgram, name, err)
		}
		// A missing backend must not silently turn cached field reads into undefined values.
		if _, enabled := builtinModules[name]; !enabled && (name == "pe" || name == "pcap") {
			if !slices.ContainsFunc(modules, func(m Module) bool { return m.Name == name && m.Schema != nil }) {
				return nil, fmt.Errorf("loading compiled program: unsupported module: %s", name)
			}
		}
		for _, module := range modules {
			if module.Name == name && module.Schema != nil && !reflect.DeepEqual(module.Schema, schema) {
				return nil, fmt.Errorf("module %s has an incompatible schema", name)
			}
		}
		// Reuse only the exact current built-in schema after validation and
		// host compatibility checks. Older and custom schemas remain owned copies.
		switch {
		case name == "pe" && reflect.DeepEqual(schema, peSchema):
			schemas[name] = peSchema
		case name == "pcap" && reflect.DeepEqual(schema, pcapSchema):
			schemas[name] = pcapSchema
		default:
			schemas[name] = cloneModuleSchema(schema)
		}
	}
	dependenciesMap, err := payload.decodeDependencies()
	if err != nil {
		return nil, err
	}
	rules := make([]*CompiledRule, len(payload.Rules))
	for index, serialized := range payload.Rules {
		rule, err := deserializeRule(serialized, bindings)
		if err != nil {
			return nil, fmt.Errorf("loading rule %q: %w", serialized.Name, err)
		}
		if dependencies, known := dependenciesMap[rule.Name]; known {
			rule.dependencies = append([]string{}, dependencies...)
		}
		rule.moduleSchemas = schemas
		rules[index] = rule
	}

	program := newCompiledProgramWithCacheValidation(rules, true)
	program.Stats = map[string]any{
		"rule_count":          len(rules),
		"total_bytecode_size": program.GetTotalBytecodeSize(),
	}
	if err := program.preparationErr; err != nil {
		return nil, fmt.Errorf("%w: validating loaded compiled program: %w", ErrCorruptProgram, err)
	}
	return program, nil
}

func deserializeRule(serialized serializedRule, bindings map[string]compiledModuleFunction) (*CompiledRule, error) {
	automaton, err := deserializeAutomaton(serialized.AutomatonStrings)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptProgram, err)
	}
	rule := &CompiledRule{
		moduleAccessNames:   serialized.ModuleAccessNames,
		moduleIterations:    serialized.ModuleIterations,
		Name:                serialized.Name,
		Index:               serialized.Index,
		Bytecode:            serialized.Bytecode,
		StringCount:         serialized.StringCount,
		automaton:           automaton,
		StringSets:          serialized.StringSets,
		TextStringSets:      serialized.TextStringSets,
		AnonymousStrings:    serialized.AnonymousStrings,
		StringLiterals:      serialized.StringLiterals,
		EvidencePlans:       deserializeEvidencePlans(serialized.EvidencePlans),
		Tags:                serialized.Tags,
		IsGlobal:            serialized.IsGlobal,
		IsPrivate:           serialized.IsPrivate,
		IsDead:              serialized.IsDead,
		FastScanSafe:        serialized.FastScanSafe,
		ConditionMonotonic:  serialized.ConditionMonotonic,
		RequiresStringMatch: serialized.RequiresStringMatch,
		HeaderConstraints:   serialized.HeaderConstraints,
		assertions:          serialized.Assertions,
		assertionProgram:    serialized.AssertionProgram,
		mandatoryAssertions: serialized.MandatoryAssertions,
		requiredStrings:     serialized.RequiredStrings,
		forbiddenStrings:    serialized.ForbiddenStrings,
	}
	if err := serialized.decodeRuleFields(rule); err != nil {
		return nil, err
	}
	rawModuleNames, rawModuleSignatures, err := serialized.decodeModuleReferences()
	if err != nil {
		return nil, err
	}
	if len(rawModuleNames) > 0 {
		rule.ModuleFunctions = make(map[builtinFunction]ModuleFunction, len(rawModuleNames))
		rule.ModuleNames = make(map[builtinFunction]string, len(rawModuleNames))
	}
	if len(serialized.DeadStrings) > 0 {
		rule.DeadStrings = make(map[string]bool, len(serialized.DeadStrings))
		for _, id := range serialized.DeadStrings {
			rule.DeadStrings[id] = true
		}
	}
	rule.resolveAssertionStringSlots()
	for _, rawID := range slices.Sorted(maps.Keys(rawModuleNames)) {
		name := rawModuleNames[rawID]
		if builtinFunction(rawID) < firstModuleFunctionID {
			return nil, fmt.Errorf("%w: module function %q has reserved function ID %d", ErrCorruptProgram, name, rawID)
		}
		signature, exists := rawModuleSignatures[rawID]
		if !exists {
			return nil, fmt.Errorf("%w: module function %q has no serialized signature", ErrCorruptProgram, name)
		}
		if err := validateSerializedModuleFunction(name, signature); err != nil {
			return nil, err
		}
		binding, exists := bindings[name]
		if !exists {
			return nil, fmt.Errorf("module function %q is not registered", name)
		}
		if !moduleFunctionCompatible(binding.function, signature) {
			return nil, fmt.Errorf("module function %q has an incompatible signature", name)
		}
		id := builtinFunction(rawID)
		rule.ModuleFunctions[id] = cloneModuleFunction(binding.function)
		rule.ModuleNames[id] = name
	}
	return rule, nil
}

func deserializeModuleSchema(serialized *serializedModuleSchema, depth int) (*ModuleSchema, error) {
	if serialized == nil {
		return nil, nil
	}
	if depth > 32 {
		return nil, fmt.Errorf("%w: module schema exceeds maximum nesting depth", ErrCorruptProgram)
	}
	fields, err := decodeConvertedMap(serialized.Fields, nil, func(_ string, field serializedModuleField) (ModuleField, error) {
		return deserializeModuleField(field, depth+1)
	})
	if err != nil {
		return nil, err
	}
	return &ModuleSchema{Fields: fields}, nil
}

func deserializeModuleField(serialized serializedModuleField, depth int) (ModuleField, error) {
	if depth > 32 {
		return ModuleField{}, fmt.Errorf("%w: module schema exceeds maximum nesting depth", ErrCorruptProgram)
	}
	nested, err := deserializeModuleSchema(serialized.Struct, depth)
	if err != nil {
		return ModuleField{}, err
	}
	var elem *ModuleField
	if serialized.Element != nil {
		decodedElem, err := deserializeModuleField(*serialized.Element, depth+1)
		if err != nil {
			return ModuleField{}, err
		}
		elem = &decodedElem
	}
	var constant *ModuleValue
	if serialized.Constant != nil {
		copyVal := *serialized.Constant
		constant = &copyVal
	}
	return ModuleField{
		Kind:     serialized.Kind,
		Struct:   nested,
		Element:  elem,
		Constant: constant,
	}, nil
}

func deserializeHexPatternEntries(entries []serializedEntry[string, serializedHexPattern]) (map[string]*HexPattern, error) {
	out := make(map[string]*HexPattern, len(entries))
	var seen map[string]struct{}
	for i, entry := range entries {
		var err error
		seen, err = checkUniqueSerializedKey(entries, i, seen)
		if err != nil {
			return nil, err
		}
		if !entry.Value.Present {
			continue
		}
		out[entry.Key] = buildHexPatternFromSerialized(entry.Value)
	}
	return out, nil
}

func checkUniqueSerializedKey[V any](entries []serializedEntry[string, V], i int, seen map[string]struct{}) (map[string]struct{}, error) {
	key := entries[i].Key
	if seen != nil {
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: duplicate serialized map key %v", ErrCorruptProgram, key)
		}
		seen[key] = struct{}{}
		return seen, nil
	}
	if i == 0 || key > entries[i-1].Key {
		return nil, nil
	}
	if key == entries[i-1].Key {
		return nil, fmt.Errorf("%w: duplicate serialized map key %v", ErrCorruptProgram, key)
	}
	seen = make(map[string]struct{}, len(entries))
	for _, prev := range entries[:i] {
		seen[prev.Key] = struct{}{}
	}
	seen[key] = struct{}{}
	return seen, nil
}

func buildHexPatternFromSerialized(pattern serializedHexPattern) *HexPattern {
	return &HexPattern{
		Tokens: pattern.Tokens, XorKeys: pattern.XorKeys,
		XorRange: pattern.XorRange, cacheKey: pattern.CacheKey, cacheIndex: -1,
	}
}

func validateSerializedModuleFunction(name string, signature serializedModuleFunction) error {
	if signature.ReturnType == ModuleUndefined || signature.ReturnType > ModuleRegex || len(signature.Signatures) == 0 {
		return fmt.Errorf("%w: module function %q has invalid serialized signature", ErrCorruptProgram, name)
	}
	for _, args := range signature.Signatures {
		for _, arg := range args {
			if arg == ModuleUndefined || arg > ModuleRegex {
				return fmt.Errorf("%w: module function %q has invalid serialized argument type %d", ErrCorruptProgram, name, arg)
			}
		}
	}
	for _, ret := range signature.ReturnTypes {
		if ret > ModuleRegex {
			return fmt.Errorf("%w: module function %q has invalid serialized return type %d", ErrCorruptProgram, name, ret)
		}
	}
	return nil
}

func deserializeModuleRegexes(serialized []serializedModuleRegex) ([]*compiledModuleRegex, error) {
	if len(serialized) == 0 {
		return nil, nil
	}
	out := make([]*compiledModuleRegex, len(serialized))
	for index, item := range serialized {
		entry := &compiledModuleRegex{
			code:  item.Code,
			flags: item.Flags,
		}
		if err := regex.ValidateBytecode(entry.code); err != nil {
			return nil, fmt.Errorf("%w: module regex %d: %w", ErrCorruptProgram, index, err)
		}
		if err := validateCompiledModuleRegex(entry); err != nil {
			return nil, fmt.Errorf("%w: module regex %d: %w", ErrCorruptProgram, index, err)
		}
		out[index] = entry
	}
	return out, nil
}

func moduleFunctionCompatible(function ModuleFunction, serialized serializedModuleFunction) bool {
	if function.ReturnType != serialized.ReturnType {
		return false
	}
	for index, required := range serialized.Signatures {
		resultType := serialized.ReturnType
		if index < len(serialized.ReturnTypes) && serialized.ReturnTypes[index] != ModuleUndefined {
			resultType = serialized.ReturnTypes[index]
		}
		found := false
		for _, candidate := range function.Signatures {
			if slices.Equal(candidate.Arguments, required) && candidate.resultType(function.ReturnType) == resultType {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func moduleBindingsForLoad(modules []Module) (map[string]compiledModuleFunction, error) {
	registered := defaultModules()
	for _, module := range modules {
		if module.Name == "" {
			return nil, errors.New("custom module has an empty name")
		}
		registered[module.Name] = module
	}
	bindings, err := compileModuleFunctions(registered)
	if err != nil {
		return nil, fmt.Errorf("configuring modules for compiled program: %w", err)
	}
	return bindings, nil
}

// deserializeAutomaton rebuilds a rule's automaton from its serialized
// pattern metadata. Construction stays deferred: the trie, failure links, and
// flat tables are materialized lazily on the first local per-rule search, so
// unmarshaling a program no longer pays for per-rule transition tables that
// normal shared-automaton scans never read.
func deserializeAutomaton(infos []acStringInfo) (*acAutomaton, error) {
	if len(infos) == 0 {
		return nil, nil
	}
	_ = mustACIndex(len(infos) - 1)
	stateHint := 1
	var patternBytes uint32
	for i := range infos {
		length := len(infos[i].Data)
		if length > maxAutomatonPatternLength || int(patternBytes) > maxAutomatonPatternBytes-length {
			return nil, errors.New("automaton pattern storage limit exceeded")
		}
		patternBytes += uint32(length)
		infos[i].Length = length
		stateHint += length
	}
	automaton := &acAutomaton{
		outputs:      make([]int32, 0, max(16, len(infos))),
		strings:      infos,
		StringCount:  len(infos),
		deferred:     true,
		stateHint:    stateHint,
		patternBytes: patternBytes,
	}
	return automaton, nil
}

func deserializeRegexPattern(serialized serializedRegexPattern) RegexPattern {
	atomMinOffset, atomMaxOffset, atomMaxSuffix := serialized.atomBounds()
	pattern := RegexPattern{
		boundedAlternation:   serialized.BoundedAlternation,
		verification:         serialized.Verification,
		Code:                 serialized.Code,
		CaptureCode:          serialized.CaptureCode,
		CaptureGroups:        serialized.CaptureGroups,
		Flags:                serialized.Flags,
		prefix:               serialized.Prefix,
		widePrefix:           serialized.WidePrefix,
		atom:                 serialized.Atom,
		wideAtom:             serialized.WideAtom,
		atomMinOffset:        atomMinOffset,
		atomMaxOffset:        atomMaxOffset,
		atomMaxSuffix:        atomMaxSuffix,
		streamPriorityBound:  serialized.StreamPriorityBound,
		maxLength:            serialized.MaxLength,
		atomASCIINoCase:      serialized.AtomASCIINoCase,
		alternativeAtoms:     deserializeRegexAtoms(serialized.AlternativeAtoms),
		wideAlternativeAtoms: deserializeRegexAtoms(serialized.WideAlternativeAtoms),
		byteSet:              regex.NewByteSet(serialized.ByteSet),
		byteSetMinOffset:     serialized.ByteSetMinOffset,
		byteSetMaxOffset:     serialized.ByteSetMaxOffset,
		byteSetCount:         serialized.ByteSetCount,
		byteSetLower:         serialized.ByteSetLower,
		byteSetUpper:         serialized.ByteSetUpper,
		byteSetContiguous:    serialized.ByteSetContiguous,
		byteSetValues:        serialized.ByteSetValues,
		fixedByteSets:        make([]regex.ByteSet, len(serialized.FixedByteSets)),
		anchored:             serialized.Anchored,
		cacheKey:             serialized.CacheKey,
		cacheIndex:           -1,
		firstByteSet:         regex.NewByteSet(serialized.FirstByteSet),
		hasFirstByteSet:      serialized.HasFirstByteSet,
		precedingByteSet:     regex.NewByteSet(serialized.PrecedingByteSet),
		hasPrecedingByteSet:  serialized.HasPrecedingByteSet,
		exactPrefixSuffix:    serialized.ExactPrefixSuffix,
		wideExactPrefix:      serialized.WideExactPrefix,
		hasPrefixRepeat:      serialized.HasPrefixRepeat,
		prefixRepeatClass:    regex.NewByteSet(serialized.PrefixRepeatClass),
		prefixRepeatMin:      serialized.PrefixRepeatMin,
		prefixRepeatMax:      serialized.PrefixRepeatMax,
	}
	if pattern.boundedAlternation != nil {
		pattern.boundedAlternation.prepareOrder()
	}
	for index, values := range serialized.FixedByteSets {
		pattern.fixedByteSets[index] = regex.NewByteSet(values)
	}
	if len(pattern.CaptureCode) == 0 {
		pattern.boundedClass = compileBoundedClass(pattern.Code, pattern.Flags)
	}
	if serialized.LeadingGap != nil {
		pattern.leadingGap = &regexLeadingGapPlan{
			leadingSet: regex.NewByteSet(serialized.LeadingGap.LeadingSet),
			gapSet:     regex.NewByteSet(serialized.LeadingGap.GapSet),
			gapMin:     serialized.LeadingGap.GapMin,
			gapMax:     serialized.LeadingGap.GapMax,
			atoms:      deserializeRegexAtoms(serialized.LeadingGap.Atoms),
		}
	}
	return pattern
}

func deserializeRegexAtoms(atoms []serializedRegexAtom) []regexPrefilterAtom {
	result := make([]regexPrefilterAtom, len(atoms))
	for index, atom := range atoms {
		result[index] = regexPrefilterAtom{
			data: atom.Data, minOffset: atom.MinOffset, maxOffset: atom.MaxOffset,
			maxSuffix: atom.MaxSuffix, score: atom.Score, asciiNoCase: atom.ASCIINoCase,
		}
	}
	return result
}

func deserializeCaptureBindingSlice(bindings []serializedCaptureBinding) []ast.CaptureBinding {
	result := make([]ast.CaptureBinding, len(bindings))
	for index, binding := range bindings {
		result[index] = ast.CaptureBinding{Name: binding.Name, Group: binding.Group}
	}
	return result
}

func deserializeEvidencePlans(plans []serializedEvidencePlan) []EvidencePlan {
	result := make([]EvidencePlan, len(plans))
	for index, plan := range plans {
		result[index] = EvidencePlan(plan)
	}
	return result
}
