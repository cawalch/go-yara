//go:build !goyara_no_pe && !goyara_minimal

package compiler

import (
	pe "github.com/cawalch/go-pe"
)

func addPEExportsSchemaFields(schema *ModuleSchema) {
	fields := schema.Fields
	fields["number_of_exports"] = ModuleField{Kind: ModuleInteger}
	fields["export_details"] = ModuleField{Kind: ModuleArray, Element: &ModuleField{Kind: ModuleStruct,
		Struct: &ModuleSchema{Fields: map[string]ModuleField{
			"ordinal": {Kind: ModuleInteger}, "rva": {Kind: ModuleInteger}, "offset": {Kind: ModuleInteger},
			"name": {Kind: ModuleString}, "forward_name": {Kind: ModuleString},
		}},
	}}
}

func addPEExportTimestampSchemaFields(schema *ModuleSchema) {
	schema.Fields["export_timestamp"] = ModuleField{Kind: ModuleInteger}
}

func addPEDLLNameSchemaFields(schema *ModuleSchema) {
	schema.Fields["dll_name"] = ModuleField{Kind: ModuleString}
}

// A non-nil cache records success or failure independently of import parsing.
// go-pe owns parsing limits; the adapter limits exposure to libyara's 16,384 slots.
type peExportData struct {
	symbols    []pe.ExportSymbol
	dllName    string
	details    ModuleValue
	index      *peExportIndex
	queries    int
	fileSize   int64
	timestamp  uint32
	valid      bool
	hasDLLName bool
	present    bool // A missing directory has no timestamp; zero is a valid timestamp.
}

type peExportIndex struct {
	byName    map[string]int
	byOrdinal map[int64]int
}

func (image *peImage) loadExports() *peExportData {
	if image.exports != nil {
		return image.exports
	}
	done := peCancelDone(image.context)
	if scanCanceled(done) {
		return &peExportData{}
	}
	image.exports = &peExportData{fileSize: image.context.FileSize}
	directory, err := image.file.Exports(peScanData(image.context))
	if err != nil {
		return image.exports
	}
	image.exports.valid = true
	if directory == nil {
		return image.exports
	}
	image.exports.present = true
	image.exports.timestamp = directory.TimeDateStamp
	if directory.DLLNameRVA != 0 {
		offset, ok := image.file.RVAToOffset(directory.DLLNameRVA)
		image.exports.hasDLLName = ok && offset > 0
		image.exports.dllName = directory.DLL
	}
	image.exports.symbols = directory.Symbols[:min(len(directory.Symbols), 16384)]
	return image.exports
}

func (image *peImage) exportField(name string) ModuleValue {
	exports := image.loadExports()
	if !exports.valid {
		return ModuleValue{}
	}
	if name == "number_of_exports" {
		return IntegerValue(int64(len(exports.symbols)))
	}
	if name == "dll_name" {
		if exports.hasDLLName {
			return StringValue(exports.dllName)
		}
		return ModuleValue{}
	}
	if name == "export_timestamp" {
		if exports.present {
			return IntegerValue(int64(exports.timestamp))
		}
		return ModuleValue{}
	}
	if exports.details.Type == ModuleUndefined {
		done := peCancelDone(image.context)
		values := make([]ModuleValue, len(exports.symbols))
		views := make([]peExportView, len(values))
		for i := range values {
			if scanCanceledAt(done, i) {
				return ModuleValue{}
			}
			view := &views[i]
			view.symbol, view.image = &exports.symbols[i], image
			view.object = moduleObject{kind: ModuleStruct, getter: view}
			values[i] = ModuleValue{Type: ModuleStruct, object: &view.object}
		}
		exports.details = peArray(values)
	}
	return exports.details
}

type peExportView struct {
	object moduleObject
	symbol *pe.ExportSymbol
	image  *peImage
}

func (view *peExportView) field(name string) ModuleValue {
	symbol := view.symbol
	switch name {
	case "ordinal":
		return IntegerValue(int64(symbol.Ordinal))
	case "rva":
		return IntegerValue(int64(symbol.RVA))
	case "name":
		if len(symbol.Names) != 0 {
			return StringValue(symbol.Names[0][:min(len(symbol.Names[0]), 512)])
		}
	case "forward_name":
		if symbol.Forwarded {
			return StringValue(symbol.Forwarder[:min(len(symbol.Forwarder), 512)])
		}
	case "offset":
		if !symbol.Forwarded {
			if offset := peRVAToOffset(view.image.file, symbol.RVA, view.image.exports.fileSize); offset >= 0 {
				return IntegerValue(offset)
			}
		}
	}
	return ModuleValue{}
}
