package compiler

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cawalch/go-yara/ast"
)

func compareSerializedEntries[K cmp.Ordered, V any](a, b serializedEntry[K, V]) int {
	return cmp.Compare(a.Key, b.Key)
}

func sortedMapEntries[K cmp.Ordered, V, S any](values map[K]V, build func(K, V) S) []serializedEntry[K, S] {
	if len(values) == 0 {
		return nil
	}
	out := make([]serializedEntry[K, S], 0, len(values))
	for key, val := range values {
		out = append(out, serializedEntry[K, S]{Key: key, Value: build(key, val)})
	}
	if len(out) > 1 {
		slices.SortFunc(out, compareSerializedEntries[K, S])
	}
	return out
}

func sortedMapEntriesIdentity[K cmp.Ordered, V any](values map[K]V) []serializedEntry[K, V] {
	return sortedMapEntries(values, func(_ K, val V) V { return val })
}

func sortedMapEntriesErr[K cmp.Ordered, V, S any](values map[K]V, build func(K, V) (S, error)) ([]serializedEntry[K, S], error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]serializedEntry[K, S], 0, len(values))
	for key, val := range values {
		encoded, err := build(key, val)
		if err != nil {
			return nil, err
		}
		out = append(out, serializedEntry[K, S]{Key: key, Value: encoded})
	}
	if len(out) > 1 {
		slices.SortFunc(out, compareSerializedEntries[K, S])
	}
	return out, nil
}

func serializeModuleSchema(schema *ModuleSchema, depth int) (*serializedModuleSchema, error) {
	if schema == nil {
		return nil, nil
	}
	if depth > 32 {
		return nil, errors.New("module schema is recursive or exceeds 32 levels")
	}
	fields, err := sortedMapEntriesErr(schema.Fields, func(_ string, field ModuleField) (serializedModuleField, error) {
		return serializeModuleField(field, depth+1)
	})
	if err != nil {
		return nil, err
	}
	return &serializedModuleSchema{Fields: fields}, nil
}

func serializeModuleField(field ModuleField, depth int) (serializedModuleField, error) {
	if depth > 32 {
		return serializedModuleField{}, errors.New("module schema is recursive or exceeds 32 levels")
	}
	nested, err := serializeModuleSchema(field.Struct, depth)
	if err != nil {
		return serializedModuleField{}, err
	}
	var elem *serializedModuleField
	if field.Element != nil {
		encodedElem, err := serializeModuleField(*field.Element, depth+1)
		if err != nil {
			return serializedModuleField{}, err
		}
		elem = &encodedElem
	}
	return serializedModuleField{
		Kind:     field.Kind,
		Struct:   nested,
		Element:  elem,
		Constant: field.Constant,
	}, nil
}

func serializeDeterministicProgram(cp *CompiledProgram) (serializedProgram, error) {
	schemaEntries, err := sortedMapEntriesErr(cp.moduleSchemas, func(name string, schema *ModuleSchema) (*serializedModuleSchema, error) {
		encoded, err := serializeModuleSchema(schema, 0)
		if err != nil {
			return nil, fmt.Errorf("serializing module schema %q: %w", name, err)
		}
		return encoded, nil
	})
	if err != nil {
		return serializedProgram{}, err
	}

	dependencyEntries := sortedMapEntries(cp.DependencyGraph(), func(_ string, deps []string) []string {
		cloned := slices.Clone(deps)
		slices.Sort(cloned)
		return cloned
	})

	payload := serializedProgram{
		ModuleSchemaEntries: schemaEntries,
		Rules:               make([]serializedRule, len(cp.Rules)),
		DependencyEntries:   dependencyEntries,
	}
	for index, rule := range cp.Rules {
		serialized, err := serializeRule(rule)
		if err != nil {
			return serializedProgram{}, fmt.Errorf("serializing rule %q: %w", rule.Name, err)
		}
		payload.Rules[index] = serialized
	}
	return payload, nil
}

func serializeRule(rule *CompiledRule) (serializedRule, error) {
	modifierEntries, err := serializeStringModifierEntries(rule.StringModifiers)
	if err != nil {
		return serializedRule{}, err
	}
	metaEntries, err := serializeScalarEntries(rule.Meta)
	if err != nil {
		return serializedRule{}, fmt.Errorf("serializing metadata: %w", err)
	}

	serialized := serializedRule{
		ModuleAccessNames:     rule.moduleAccessNames,
		ModuleIterations:      rule.moduleIterations,
		Name:                  rule.Name,
		Index:                 rule.Index,
		Bytecode:              rule.Bytecode,
		StringCount:           rule.StringCount,
		StringEntries:         sortedMapEntriesIdentity(rule.Strings),
		StringSets:            rule.StringSets,
		TextStringSets:        rule.TextStringSets,
		AnonymousStrings:      rule.AnonymousStrings,
		StringLiterals:        rule.StringLiterals,
		ModuleRegexes:         serializeModuleRegexes(rule.moduleRegexes),
		StringKindEntries:     sortedMapEntriesIdentity(rule.StringKinds),
		StringModifierEntries: modifierEntries,
		CaptureBindingEntries: serializeCaptureBindingEntries(rule.CaptureBindings),
		EvidencePlans:         serializeEvidencePlans(rule.EvidencePlans),
		TextPatternEntries:    sortedMapEntriesIdentity(rule.TextPatterns),
		RegexPatternEntries: sortedMapEntries(rule.RegexPatterns, func(_ string, pat RegexPattern) serializedRegexPattern {
			return serializeRegexPattern(pat)
		}),
		HexPatternEntries:   sortedMapEntries(rule.HexPatterns, serializeHexPatternEntry),
		StatEntries:         serializeIntegerStatEntries(rule.Stats),
		ExternalSlotEntries: sortedMapEntriesIdentity(rule.ExternalSlots),
		GlobalSlotEntries:   sortedMapEntriesIdentity(rule.GlobalSlots),
		GlobalValueEntries:  sortedMapEntries(rule.GlobalValues, serializeGlobalValueEntry),
		Tags:                rule.Tags,
		MetaEntries:         metaEntries,
		IsGlobal:            rule.IsGlobal,
		IsPrivate:           rule.IsPrivate,
		IsDead:              rule.IsDead,
		DeadStrings:         slices.Sorted(maps.Keys(rule.DeadStrings)),
		FastScanSafe:        rule.FastScanSafe,
		ConditionMonotonic:  rule.ConditionMonotonic,
		RequiresStringMatch: rule.RequiresStringMatch,
		HeaderConstraints:   rule.HeaderConstraints,
		FixedOffsetEntries:  sortedMapEntriesIdentity(rule.fixedOffsets),
		Assertions:          rule.assertions,
		AssertionProgram:    rule.assertionProgram,
		MandatoryAssertions: rule.mandatoryAssertions,
		RequiredStrings:     rule.requiredStrings,
		ForbiddenStrings:    rule.forbiddenStrings,
	}
	if rule.automaton != nil {
		serialized.AutomatonStrings = rule.automaton.strings
	}
	serialized.ModuleNameEntries, serialized.ModuleSignatureEntries = serializeRuleModules(rule.ModuleNames, rule.ModuleFunctions)
	return serialized, nil
}

func serializeRuleModules(
	moduleNames map[builtinFunction]string,
	moduleFunctions map[builtinFunction]ModuleFunction,
) ([]serializedEntry[uint8, string], []serializedEntry[uint8, serializedModuleFunction]) {
	if len(moduleNames) == 0 {
		return nil, nil
	}
	nameEntries := make([]serializedEntry[uint8, string], 0, len(moduleNames))
	var sigEntries []serializedEntry[uint8, serializedModuleFunction]
	if len(moduleFunctions) > 0 {
		sigEntries = make([]serializedEntry[uint8, serializedModuleFunction], 0, len(moduleFunctions))
	}
	for id, name := range moduleNames {
		rawID := uint8(id)
		nameEntries = append(nameEntries, serializedEntry[uint8, string]{Key: rawID, Value: name})
		if function, exists := moduleFunctions[id]; exists {
			sigEntries = append(sigEntries, serializedEntry[uint8, serializedModuleFunction]{
				Key:   rawID,
				Value: serializeModuleFunction(function),
			})
		}
	}
	if len(nameEntries) > 1 {
		slices.SortFunc(nameEntries, compareSerializedEntries[uint8, string])
	}
	if len(sigEntries) > 1 {
		slices.SortFunc(sigEntries, compareSerializedEntries[uint8, serializedModuleFunction])
	}
	return nameEntries, sigEntries
}

func serializeHexPatternEntry(_ string, pattern *HexPattern) serializedHexPattern {
	if pattern == nil {
		return serializedHexPattern{}
	}
	return serializedHexPattern{
		Present:  true,
		Tokens:   pattern.Tokens,
		XorKeys:  pattern.XorKeys,
		XorRange: pattern.XorRange,
		CacheKey: pattern.cacheKey,
	}
}

func serializeGlobalValueEntry(_ string, value compiledGlobalValue) serializedGlobalValue {
	return serializedGlobalValue{
		Type: value.valueType, Int: value.intVal, Double: value.doubleVal, String: value.stringVal,
	}
}

func serializeModuleFunction(function ModuleFunction) serializedModuleFunction {
	signatures := make([][]ModuleValueType, len(function.Signatures))
	returns := make([]ModuleValueType, len(function.Signatures))
	for index, signature := range function.Signatures {
		signatures[index] = slices.Clone(signature.Arguments)
		returns[index] = signature.resultType(function.ReturnType)
	}
	return serializedModuleFunction{Signatures: signatures, ReturnTypes: returns, ReturnType: function.ReturnType}
}

func serializeModuleRegexes(regexes []*compiledModuleRegex) []serializedModuleRegex {
	if len(regexes) == 0 {
		return nil
	}
	out := make([]serializedModuleRegex, len(regexes))
	for index, entry := range regexes {
		if entry == nil {
			continue
		}
		out[index] = serializedModuleRegex{
			Code:  entry.code,
			Flags: entry.flags,
		}
	}
	return out
}

func serializeRegexPattern(pattern RegexPattern) serializedRegexPattern {
	serialized := serializedRegexPattern{
		BoundedAlternation:   pattern.boundedAlternation,
		Verification:         pattern.verification,
		Code:                 pattern.Code,
		CaptureCode:          pattern.CaptureCode,
		CaptureGroups:        pattern.CaptureGroups,
		Flags:                pattern.Flags,
		Prefix:               pattern.prefix,
		WidePrefix:           pattern.widePrefix,
		Atom:                 pattern.atom,
		WideAtom:             pattern.wideAtom,
		AtomMinOffset:        pattern.atomMinOffset,
		AtomMaxOffset:        pattern.atomMaxOffset,
		AtomMaxSuffix:        pattern.atomMaxSuffix,
		StreamPriorityBound:  pattern.streamPriorityBound,
		MaxLength:            pattern.maxLength,
		AtomASCIINoCase:      pattern.atomASCIINoCase,
		AlternativeAtoms:     serializeRegexAtoms(pattern.alternativeAtoms),
		WideAlternativeAtoms: serializeRegexAtoms(pattern.wideAlternativeAtoms),
		ByteSet:              pattern.byteSet.Values(),
		ByteSetMinOffset:     pattern.byteSetMinOffset,
		ByteSetMaxOffset:     pattern.byteSetMaxOffset,
		ByteSetCount:         pattern.byteSetCount,
		ByteSetLower:         pattern.byteSetLower,
		ByteSetUpper:         pattern.byteSetUpper,
		ByteSetContiguous:    pattern.byteSetContiguous,
		ByteSetValues:        pattern.byteSetValues,
		FixedByteSets:        make([][]byte, len(pattern.fixedByteSets)),
		Anchored:             pattern.anchored,
		CacheKey:             pattern.cacheKey,
		FirstByteSet:         pattern.firstByteSet.Values(),
		HasFirstByteSet:      pattern.hasFirstByteSet,
		PrecedingByteSet:     pattern.precedingByteSet.Values(),
		HasPrecedingByteSet:  pattern.hasPrecedingByteSet,
		ExactPrefixSuffix:    pattern.exactPrefixSuffix,
		WideExactPrefix:      pattern.wideExactPrefix,
		HasPrefixRepeat:      pattern.hasPrefixRepeat,
		PrefixRepeatClass:    pattern.prefixRepeatClass.Values(),
		PrefixRepeatMin:      pattern.prefixRepeatMin,
		PrefixRepeatMax:      pattern.prefixRepeatMax,
	}
	for index, set := range pattern.fixedByteSets {
		serialized.FixedByteSets[index] = set.Values()
	}
	if pattern.leadingGap != nil {
		serialized.LeadingGap = &serializedLeadingGap{
			LeadingSet: pattern.leadingGap.leadingSet.Values(),
			GapSet:     pattern.leadingGap.gapSet.Values(),
			GapMin:     pattern.leadingGap.gapMin,
			GapMax:     pattern.leadingGap.gapMax,
			Atoms:      serializeRegexAtoms(pattern.leadingGap.atoms),
		}
	}
	return serialized
}

func serializeRegexAtoms(atoms []regexPrefilterAtom) []serializedRegexAtom {
	serialized := make([]serializedRegexAtom, len(atoms))
	for index, atom := range atoms {
		serialized[index] = serializedRegexAtom{
			Data: atom.data, MinOffset: atom.minOffset, MaxOffset: atom.maxOffset,
			MaxSuffix: atom.maxSuffix, Score: atom.score, ASCIINoCase: atom.asciiNoCase,
		}
	}
	return serialized
}

func serializeStringModifierEntries(
	all map[string][]ast.StringModifier,
) ([]serializedEntry[string, []serializedStringModifier], error) {
	return sortedMapEntriesErr(all, func(_ string, modifiers []ast.StringModifier) ([]serializedStringModifier, error) {
		encoded := make([]serializedStringModifier, len(modifiers))
		for index, modifier := range modifiers {
			serialized := serializedStringModifier{Type: modifier.Type}
			switch value := modifier.Value.(type) {
			case nil:
				serialized.ValueKind = serializedModifierNone
			case string:
				serialized.ValueKind = serializedModifierString
				serialized.String = value
			case ast.XorRange:
				serialized.ValueKind = serializedModifierXorRange
				serialized.XorMinimum = value.Min
				serialized.XorMaximum = value.Max
			case []ast.CaptureBinding:
				serialized.ValueKind = serializedModifierCapture
				serialized.Captures = serializeCaptureBindingSlice(value)
			default:
				return nil, fmt.Errorf("unsupported value type %T for string modifier", modifier.Value)
			}
			encoded[index] = serialized
		}
		return encoded, nil
	})
}

func serializeCaptureBindingEntries(all map[string][]ast.CaptureBinding) []serializedEntry[string, []serializedCaptureBinding] {
	return sortedMapEntries(all, func(_ string, bindings []ast.CaptureBinding) []serializedCaptureBinding {
		return serializeCaptureBindingSlice(bindings)
	})
}

func serializeCaptureBindingSlice(bindings []ast.CaptureBinding) []serializedCaptureBinding {
	result := make([]serializedCaptureBinding, len(bindings))
	for index, binding := range bindings {
		result[index] = serializedCaptureBinding{Name: binding.Name, Group: binding.Group}
	}
	return result
}

func serializeEvidencePlans(plans []EvidencePlan) []serializedEvidencePlan {
	result := make([]serializedEvidencePlan, len(plans))
	for index, plan := range plans {
		result[index] = serializedEvidencePlan(plan)
	}
	return result
}

func serializeScalarEntries(values map[string]any) ([]serializedEntry[string, serializedScalar], error) {
	return sortedMapEntriesErr(values, func(name string, raw any) (serializedScalar, error) {
		switch value := raw.(type) {
		case string:
			return serializedScalar{Kind: serializedScalarString, String: value}, nil
		case int64:
			return serializedScalar{Kind: serializedScalarInt, Int: value}, nil
		case bool:
			return serializedScalar{Kind: serializedScalarBool, Bool: value}, nil
		default:
			return serializedScalar{}, fmt.Errorf("unsupported scalar value type %T for %q", raw, name)
		}
	})
}

func serializeIntegerStatEntries(stats map[string]any) []serializedEntry[string, int] {
	if len(stats) == 0 {
		return nil
	}
	var out []serializedEntry[string, int]
	for name, raw := range stats {
		if value, ok := raw.(int); ok {
			if out == nil {
				out = make([]serializedEntry[string, int], 0, len(stats))
			}
			out = append(out, serializedEntry[string, int]{Key: name, Value: value})
		}
	}
	if len(out) > 1 {
		slices.SortFunc(out, compareSerializedEntries[string, int])
	}
	return out
}
