package compiler

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/cawalch/go-yara/internal/goblimit"
)

const (
	compiledProgramMagic = "GOYARA\x00"
	// Version 20 replaces map wire fields with sorted entry slices for byte-deterministic output.
	// Version 21 adds OpCountMatchesIn without changing earlier opcodes.
	// Version 22 adds OpPushRule32 and retains the earlier compact rule-reference opcodes.
	compiledProgramVersion = uint16(22)
)

// ErrCorruptProgram indicates a malformed, truncated, incompatible-version, or
// internally inconsistent serialized CompiledProgram artifact.
var ErrCorruptProgram = errors.New("corrupt compiled program")

// MarshalBinary serializes a compiled program using the current versioned
// go-yara format. Runtime external-variable values are deliberately omitted.
// Automata are serialized as pattern metadata, without materializing deferred
// transition tables.
// Output is byte-identical for equal compilation inputs.
func (cp *CompiledProgram) MarshalBinary() ([]byte, error) {
	if cp == nil {
		return nil, errors.New("cannot serialize a nil compiled program")
	}
	if err := cp.Validate(); err != nil {
		return nil, fmt.Errorf("serializing invalid compiled program: %w", err)
	}

	payload, err := serializeDeterministicProgram(cp)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	output.Grow(8192 + len(cp.Rules)*2560 + len(cp.moduleSchemas)*10240)
	if _, err := output.WriteString(compiledProgramMagic); err != nil {
		return nil, err
	}
	if err := binary.Write(&output, binary.BigEndian, compiledProgramVersion); err != nil {
		return nil, fmt.Errorf("writing compiled program version: %w", err)
	}
	if err := gob.NewEncoder(&output).Encode(payload); err != nil {
		return nil, fmt.Errorf("encoding compiled program: %w", err)
	}
	return output.Bytes(), nil
}

// WriteTo writes the versioned compiled-program representation to writer.
// Output is byte-identical for equal compilation inputs.
func (cp *CompiledProgram) WriteTo(writer io.Writer) (int64, error) {
	data, err := cp.MarshalBinary()
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(writer, bytes.NewReader(data))
	if err != nil {
		return written, fmt.Errorf("writing compiled program: %w", err)
	}
	return written, nil
}

// UnmarshalCompiledProgram loads a compiled program. Built-in modules are
// rebound automatically; pass custom modules used by the original compiler.
func UnmarshalCompiledProgram(data []byte, modules ...Module) (*CompiledProgram, error) {
	return ReadCompiledProgram(bytes.NewBuffer(data), modules...)
}

// ReadCompiledProgram reads a versioned compiled program. Built-in modules are
// rebound automatically; pass custom modules used by the original compiler.
func ReadCompiledProgram(reader io.Reader, modules ...Module) (*CompiledProgram, error) {
	magic := make([]byte, len(compiledProgramMagic))
	if _, err := io.ReadFull(reader, magic); err != nil {
		return nil, fmt.Errorf("%w: reading compiled program header: %w", ErrCorruptProgram, err)
	}
	if string(magic) != compiledProgramMagic {
		return nil, fmt.Errorf("%w: invalid compiled program magic", ErrCorruptProgram)
	}
	var version uint16
	if err := binary.Read(reader, binary.BigEndian, &version); err != nil {
		return nil, fmt.Errorf("%w: reading compiled program version: %w", ErrCorruptProgram, err)
	}
	if version < 4 || version > compiledProgramVersion {
		return nil, fmt.Errorf("%w: unsupported compiled program version %d; rebuild with format version %d", ErrCorruptProgram, version, compiledProgramVersion)
	}

	const maxCompiledProgramBytes = 256 << 20
	var data []byte
	var err error
	buf, buffered := reader.(*bytes.Buffer)
	if buffered {
		data = buf.Bytes()[:min(buf.Len(), maxCompiledProgramBytes)]
	} else {
		data, err = goblimit.Read(reader, maxCompiledProgramBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: reading compiled program: %w", ErrCorruptProgram, err)
		}
	}
	used, err := goblimit.Check(data, reflect.TypeFor[serializedProgram](), maxCompiledProgramBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: inspecting compiled program: %w", ErrCorruptProgram, err)
	}
	if buffered {
		buf.Next(used)
	}
	var payload serializedProgram
	if err := gob.NewDecoder(bytes.NewReader(data[:used])).Decode(&payload); err != nil {
		return nil, fmt.Errorf("%w: decoding compiled program: %w", ErrCorruptProgram, err)
	}
	return deserializeProgram(payload, modules)
}

func cloneByteMap(values map[string][]byte) map[string][]byte {
	result := make(map[string][]byte, len(values))
	for name, value := range values {
		result[name] = slices.Clone(value)
	}
	return result
}

func cloneStringSlices(values [][]string) [][]string {
	result := make([][]string, len(values))
	for index, value := range values {
		result[index] = slices.Clone(value)
	}
	return result
}
