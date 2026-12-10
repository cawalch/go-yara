package compiler

import "cmp"

// serializeProgram returns a legacy map-populated serializedProgram for white-box
// format-compatibility tests that mutate legacy map fields before encoding.
func serializeProgram(cp *CompiledProgram) (serializedProgram, error) {
	payload, err := serializeDeterministicProgram(cp)
	if err != nil {
		return serializedProgram{}, err
	}
	schemas := make(map[string]*ModuleSchema, len(payload.ModuleSchemaEntries))
	for _, entry := range payload.ModuleSchemaEntries {
		schema, err := deserializeModuleSchema(entry.Value, 0)
		if err != nil {
			return serializedProgram{}, err
		}
		schemas[entry.Key] = schema
	}
	payload.ModuleSchemas = schemas
	payload.Dependencies = entriesToMap(payload.DependencyEntries, false)
	payload.ModuleSchemaEntries = nil
	payload.DependencyEntries = nil
	for index := range payload.Rules {
		ruleToLegacyMaps(&payload.Rules[index])
	}
	return payload, nil
}

func entriesToMap[K cmp.Ordered, V any](entries []serializedEntry[K, V], allocateEmpty bool) map[K]V {
	if len(entries) == 0 && !allocateEmpty {
		return nil
	}
	out := make(map[K]V, len(entries))
	for _, entry := range entries {
		out[entry.Key] = entry.Value
	}
	return out
}

func ruleToLegacyMaps(rule *serializedRule) {
	rule.Strings = entriesToMap(rule.StringEntries, true)
	rule.StringKinds = entriesToMap(rule.StringKindEntries, false)
	rule.StringModifiers = entriesToMap(rule.StringModifierEntries, true)
	rule.CaptureBindings = entriesToMap(rule.CaptureBindingEntries, true)
	rule.TextPatterns = entriesToMap(rule.TextPatternEntries, true)
	rule.RegexPatterns = entriesToMap(rule.RegexPatternEntries, true)
	rule.HexPatterns = entriesToMap(rule.HexPatternEntries, true)
	rule.Stats = entriesToMap(rule.StatEntries, true)
	rule.ExternalSlots = entriesToMap(rule.ExternalSlotEntries, false)
	rule.GlobalSlots = entriesToMap(rule.GlobalSlotEntries, false)
	rule.GlobalValues = entriesToMap(rule.GlobalValueEntries, true)
	rule.Meta = entriesToMap(rule.MetaEntries, true)
	rule.FixedOffsets = entriesToMap(rule.FixedOffsetEntries, false)
	rule.ModuleNames = entriesToMap(rule.ModuleNameEntries, false)
	rule.ModuleSignatures = entriesToMap(rule.ModuleSignatureEntries, false)
	rule.StringEntries = nil
	rule.StringKindEntries = nil
	rule.StringModifierEntries = nil
	rule.CaptureBindingEntries = nil
	rule.TextPatternEntries = nil
	rule.RegexPatternEntries = nil
	rule.HexPatternEntries = nil
	rule.StatEntries = nil
	rule.ExternalSlotEntries = nil
	rule.GlobalSlotEntries = nil
	rule.GlobalValueEntries = nil
	rule.MetaEntries = nil
	rule.FixedOffsetEntries = nil
	rule.ModuleNameEntries = nil
	rule.ModuleSignatureEntries = nil
}
