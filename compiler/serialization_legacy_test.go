package compiler

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"testing"
)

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

// Exercise the supported headers with synthetic payloads in the corresponding
// map or entry representation. Historical opcode tests cover bytecode changes.
func TestSerializationSupportedHeaders(t *testing.T) {
	program := mustCompileStreamingProgram(t, `rule r { strings: $a = "abc" condition: $a }`)
	for version := uint16(4); version <= compiledProgramVersion; version++ {
		encode := serializeDeterministicProgram
		if version < 20 {
			encode = serializeProgram
		}
		payload, err := encode(program)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		buf.WriteString(compiledProgramMagic)
		if err := binary.Write(&buf, binary.BigEndian, version); err != nil {
			t.Fatal(err)
		}
		if err := gob.NewEncoder(&buf).Encode(payload); err != nil {
			t.Fatal(err)
		}
		loaded, err := ReadCompiledProgram(&buf)
		if err != nil {
			t.Fatalf("format %d: %v", version, err)
		}
		for _, input := range []string{"abc", "xyz"} {
			matched, err := loaded.Matches([]byte(input))
			if err != nil || matched != (input == "abc") {
				t.Fatalf("format %d, input %q: matched=%v, err=%v", version, input, matched, err)
			}
		}
	}
}

func TestSerializationMixedFields(t *testing.T) {
	program := mustCompileStreamingProgram(t, `rule r {
		meta: label = "current"
		strings: $a = "abc"
		condition: $a at 1
	}`)
	payload, err := serializeDeterministicProgram(program)
	if err != nil {
		t.Fatal(err)
	}
	rule := &payload.Rules[0]
	rule.Meta = map[string]serializedScalar{"label": {Kind: serializedScalarString, String: "legacy"}}
	rule.FixedTextOffsets = map[string]int64{"$a": 3}
	rule.FixedOffsets = map[string]int64{"$a": 2}
	for _, want := range []int64{1, 2, 3} {
		loaded, err := deserializeProgram(payload, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := loaded.Rules[0]
		if got.Meta["label"] != "current" || got.fixedOffsets["$a"] != want {
			t.Fatalf("want current metadata and offset %d, got %v and %v", want, got.Meta, got.fixedOffsets)
		}
		if len(rule.FixedOffsetEntries) > 0 {
			rule.FixedOffsetEntries = nil
		} else {
			rule.FixedOffsets = nil
		}
	}
	rule.MetaEntries = append(rule.MetaEntries, rule.MetaEntries[0])
	if _, err := deserializeProgram(payload, nil); !errors.Is(err, ErrCorruptProgram) {
		t.Fatalf("duplicate entries with legacy fallback: got %v, want ErrCorruptProgram", err)
	}
}
