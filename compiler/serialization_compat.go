package compiler

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/cawalch/go-yara/ast"
)

// Formats 4–19 used maps. Format 20 introduced sorted entry slices.
// Choose per field so mixed payloads retain the loader's original precedence:
// nonempty entries win, even when their contents fail validation.
type entryMapSpec[K comparable, S, V, E any] struct {
	allocateEmpty bool
	unpack        func(K, E) (V, error)
	fromLegacy    func(K, S) (V, error)
}

func decodeEntryMap[K cmp.Ordered, S, V, E any](
	entries []serializedEntry[K, E],
	legacy map[K]S,
	spec entryMapSpec[K, S, V, E],
) (map[K]V, error) {
	if len(entries) > 0 {
		out := make(map[K]V, len(entries))
		for _, entry := range entries {
			value, err := spec.unpack(entry.Key, entry.Value)
			if err != nil {
				return nil, err
			}
			if _, dup := out[entry.Key]; dup {
				return nil, fmt.Errorf("%w: duplicate serialized map key %v", ErrCorruptProgram, entry.Key)
			}
			out[entry.Key] = value
		}
		return out, nil
	}
	if legacy == nil && !spec.allocateEmpty {
		return nil, nil
	}
	out := make(map[K]V, len(legacy))
	for key, raw := range legacy {
		value, err := spec.fromLegacy(key, raw)
		if err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, nil
}

func decodeScalarEntryMap[K cmp.Ordered, V any](
	entries []serializedEntry[K, V],
	legacy map[K]V,
) (map[K]V, error) {
	return decodeEntryMap(entries, legacy, entryMapSpec[K, V, V, V]{
		unpack:     func(_ K, v V) (V, error) { return v, nil },
		fromLegacy: func(_ K, v V) (V, error) { return v, nil },
	})
}

func decodeConvertedMap[K cmp.Ordered, S, V any](
	entries []serializedEntry[K, S],
	legacy map[K]S,
	convert func(K, S) (V, error),
) (map[K]V, error) {
	return decodeEntryMap(entries, legacy, entryMapSpec[K, S, V, S]{
		allocateEmpty: true,
		unpack:        convert,
		fromLegacy:    convert,
	})
}

func (payload *serializedProgram) decodeModuleSchemas() (map[string]*ModuleSchema, error) {
	return decodeEntryMap(
		payload.ModuleSchemaEntries,
		payload.ModuleSchemas,
		entryMapSpec[string, *ModuleSchema, *ModuleSchema, *serializedModuleSchema]{
			allocateEmpty: true,
			unpack: func(_ string, entry *serializedModuleSchema) (*ModuleSchema, error) {
				return deserializeModuleSchema(entry, 0)
			},
			fromLegacy: func(_ string, schema *ModuleSchema) (*ModuleSchema, error) {
				return cloneModuleSchema(schema), nil
			},
		},
	)
}

func (payload *serializedProgram) decodeDependencies() (map[string][]string, error) {
	if len(payload.DependencyEntries) == 0 && payload.Dependencies == nil {
		return nil, nil
	}
	return decodeConvertedMap(payload.DependencyEntries, payload.Dependencies,
		func(_ string, deps []string) ([]string, error) { return slices.Clone(deps), nil })
}

func (serialized *serializedRule) decodeRuleFields(rule *CompiledRule) error {
	var err error
	rule.StringModifiers, err = deserializeStringModifiers(serialized.StringModifierEntries, serialized.StringModifiers)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCorruptProgram, err)
	}
	rule.Meta, err = deserializeScalars(serialized.MetaEntries, serialized.Meta)
	if err != nil {
		return fmt.Errorf("%w: loading metadata: %w", ErrCorruptProgram, err)
	}
	rule.moduleRegexes, err = deserializeModuleRegexes(serialized.ModuleRegexes)
	if err != nil {
		return fmt.Errorf("%w: loading module regexes: %w", ErrCorruptProgram, err)
	}

	rule.Strings, err = decodeByteMap(serialized.StringEntries, serialized.Strings)
	if err != nil {
		return err
	}
	rule.TextPatterns, err = decodeByteMap(serialized.TextPatternEntries, serialized.TextPatterns)
	if err != nil {
		return err
	}
	rule.StringKinds, err = decodeScalarEntryMap(serialized.StringKindEntries, serialized.StringKinds)
	if err != nil {
		return err
	}
	rule.CaptureBindings, err = deserializeCaptureBindings(serialized.CaptureBindingEntries, serialized.CaptureBindings)
	if err != nil {
		return err
	}
	rule.RegexPatterns, err = decodeConvertedMap(
		serialized.RegexPatternEntries,
		serialized.RegexPatterns,
		func(id string, p serializedRegexPattern) (RegexPattern, error) {
			if err := validateSerializedRegexPattern(p); err != nil {
				return RegexPattern{}, fmt.Errorf("%w: regex %q: %w", ErrCorruptProgram, id, err)
			}
			return deserializeRegexPattern(p), nil
		},
	)
	if err != nil {
		return err
	}
	rule.HexPatterns, err = deserializeHexPatterns(serialized.HexPatternEntries, serialized.HexPatterns)
	if err != nil {
		return err
	}
	rule.Stats, err = deserializeIntegerStats(serialized.StatEntries, serialized.Stats)
	if err != nil {
		return err
	}
	rule.ExternalSlots, err = decodeScalarEntryMap(serialized.ExternalSlotEntries, serialized.ExternalSlots)
	if err != nil {
		return err
	}
	rule.GlobalSlots, err = decodeScalarEntryMap(serialized.GlobalSlotEntries, serialized.GlobalSlots)
	if err != nil {
		return err
	}
	rule.GlobalValues, err = deserializeGlobalValues(serialized.GlobalValueEntries, serialized.GlobalValues)
	if err != nil {
		return err
	}
	// Format 8 stored fixed offsets only for text strings.
	legacyFixedOffsets := serialized.FixedOffsets
	if legacyFixedOffsets == nil {
		legacyFixedOffsets = serialized.FixedTextOffsets
	}
	rule.fixedOffsets, err = decodeScalarEntryMap(serialized.FixedOffsetEntries, legacyFixedOffsets)
	if err != nil {
		return err
	}
	return nil
}

func (serialized *serializedRule) decodeModuleReferences() (map[uint8]string, map[uint8]serializedModuleFunction, error) {
	rawModuleNames, err := decodeScalarEntryMap(serialized.ModuleNameEntries, serialized.ModuleNames)
	if err != nil {
		return nil, nil, err
	}
	rawModuleSignatures, err := decodeScalarEntryMap(serialized.ModuleSignatureEntries, serialized.ModuleSignatures)
	if err != nil {
		return nil, nil, err
	}
	return rawModuleNames, rawModuleSignatures, nil
}

func decodeByteMap(entries []serializedEntry[string, []byte], legacy map[string][]byte) (map[string][]byte, error) {
	return decodeConvertedMap(entries, legacy, func(_ string, b []byte) ([]byte, error) { return b, nil })
}

func deserializeHexPatterns(entries []serializedEntry[string, serializedHexPattern], legacy map[string]serializedHexPattern) (map[string]*HexPattern, error) {
	if len(entries) > 0 {
		return deserializeHexPatternEntries(entries)
	}
	out := make(map[string]*HexPattern, len(legacy))
	for identifier, pattern := range legacy {
		if !pattern.Present {
			continue
		}
		out[identifier] = buildHexPatternFromSerialized(pattern)
	}
	return out, nil
}

func deserializeGlobalValues(entries []serializedEntry[string, serializedGlobalValue], legacy map[string]serializedGlobalValue) (map[string]compiledGlobalValue, error) {
	return decodeConvertedMap(entries, legacy, func(_ string, value serializedGlobalValue) (compiledGlobalValue, error) {
		return compiledGlobalValue{
			valueType: value.Type, intVal: value.Int, doubleVal: value.Double, stringVal: value.String,
		}, nil
	})
}

func deserializeStringModifiers(
	entries []serializedEntry[string, []serializedStringModifier],
	legacy map[string][]serializedStringModifier,
) (map[string][]ast.StringModifier, error) {
	return decodeConvertedMap(entries, legacy, func(_ string, modifiers []serializedStringModifier) ([]ast.StringModifier, error) {
		decoded := make([]ast.StringModifier, len(modifiers))
		for index, serialized := range modifiers {
			modifier := ast.StringModifier{Type: serialized.Type}
			switch serialized.ValueKind {
			case serializedModifierNone:
			case serializedModifierString:
				modifier.Value = serialized.String
			case serializedModifierXorRange:
				modifier.Value = ast.XorRange{Min: serialized.XorMinimum, Max: serialized.XorMaximum}
			case serializedModifierCapture:
				modifier.Value = deserializeCaptureBindingSlice(serialized.Captures)
			default:
				return nil, fmt.Errorf("unknown serialized string modifier value kind %d", serialized.ValueKind)
			}
			decoded[index] = modifier
		}
		return decoded, nil
	})
}

func deserializeCaptureBindings(
	entries []serializedEntry[string, []serializedCaptureBinding],
	legacy map[string][]serializedCaptureBinding,
) (map[string][]ast.CaptureBinding, error) {
	return decodeConvertedMap(entries, legacy, func(_ string, bindings []serializedCaptureBinding) ([]ast.CaptureBinding, error) {
		return deserializeCaptureBindingSlice(bindings), nil
	})
}

func deserializeScalars(entries []serializedEntry[string, serializedScalar], legacy map[string]serializedScalar) (map[string]any, error) {
	return decodeConvertedMap(entries, legacy, func(name string, value serializedScalar) (any, error) {
		switch value.Kind {
		case serializedScalarString:
			return value.String, nil
		case serializedScalarInt:
			return value.Int, nil
		case serializedScalarBool:
			return value.Bool, nil
		default:
			return nil, fmt.Errorf("unknown serialized scalar kind %d for %q", value.Kind, name)
		}
	})
}

func deserializeIntegerStats(entries []serializedEntry[string, int], legacy map[string]int) (map[string]any, error) {
	return decodeConvertedMap(entries, legacy, func(_ string, value int) (any, error) { return value, nil })
}

func (serialized *serializedRegexPattern) atomBounds() (int, int, int) {
	// Formats 4–19 omitted atom fields. Missing bounds must not truncate
	// the verification window to a zero-byte atom margin.
	if len(serialized.Atom) == 0 {
		return 0, -1, -1
	}
	return serialized.AtomMinOffset, serialized.AtomMaxOffset, serialized.AtomMaxSuffix
}
