//go:build !goyara_no_pe && !goyara_minimal

package compiler

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"sync"

	pe "github.com/cawalch/go-pe"
)

// The schema is immutable. Runtime values are owned by one scan, not by go-pe
// or the compiled program. Constants are folded by the condition compiler.
var peSchema = newCanonicalPESchema()

var peSchemaExtensions = []func(*ModuleSchema){
	addPEImportsSchemaFields,
	addPEExportsSchemaFields,
	addPEExportTimestampSchemaFields,
	addPEDLLNameSchemaFields,
	addPEOverlaySchemaFields,
	addPESignaturesSchemaFields,
	addPESignatureVerifySchemaFields,
	addPEResourcesSchemaFields,
	addPEVersionInfoSchemaFields,
	addPERichSignatureSchemaFields,
	addPEDebugSchemaFields,
	addPEExtentSchemaFields,
}

func newCanonicalPESchema() *ModuleSchema {
	schema := newPESchema()
	for _, add := range peSchemaExtensions {
		add(schema)
	}
	return schema
}

var legacyPESchemas = sync.OnceValue(func() []*ModuleSchema {
	s := newPESchema()
	out := make([]*ModuleSchema, 0, len(peSchemaExtensions))
	for _, add := range peSchemaExtensions {
		out = append(out, s)
		s = cloneModuleSchema(s)
		add(s)
	}
	return out
})

// The semantic validator only reads this type tree. Reuse it so rules that
// don't import PE don't pay to reconstruct the built-in schema.
var peSemanticType = moduleFieldType(ModuleField{Kind: ModuleStruct, Struct: peSchema})

// Validate against immutable signatures without rebuilding them per compilation.
var builtinPE = peModule()
var peNativeFunctions = builtinPE.Functions

type peScanCache struct{ pe *peImage }

var notPE = &peImage{object: peStruct(map[string]ModuleValue{"is_pe": IntegerValue(0)}).object}

func peModule() Module {
	return Module{Name: "pe", Schema: peSchema, Functions: map[string]ModuleFunction{
		"exports": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleString}},
				{Arguments: []ModuleValueType{ModuleInteger}},
				{Arguments: []ModuleValueType{ModuleRegex}},
			},
			ReturnType: ModuleInteger,
		},
		"exports_index": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleString}},
				{Arguments: []ModuleValueType{ModuleInteger}},
				{Arguments: []ModuleValueType{ModuleRegex}},
			},
			ReturnType: ModuleInteger,
		},
		"imports": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleString, ModuleString}},
				{Arguments: []ModuleValueType{ModuleString, ModuleInteger}},
				{Arguments: []ModuleValueType{ModuleString}},
				{Arguments: []ModuleValueType{ModuleRegex, ModuleRegex}},
			},
			ReturnType: ModuleInteger,
		},
		"imphash": {Signatures: []ModuleSignature{{}}, ReturnType: ModuleString, Cacheable: true},
		"section_index": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleString}},
				{Arguments: []ModuleValueType{ModuleInteger}},
			},
			ReturnType: ModuleInteger,
		},
		"rva_to_offset": {
			Signatures: []ModuleSignature{{Arguments: []ModuleValueType{ModuleInteger}}},
			ReturnType: ModuleInteger,
		},
		"calculate_checksum": {Signatures: []ModuleSignature{{}}, ReturnType: ModuleInteger, Cacheable: true},
		"is_32bit":           {Signatures: []ModuleSignature{{}}, ReturnType: ModuleInteger},
		"is_64bit":           {Signatures: []ModuleSignature{{}}, ReturnType: ModuleInteger},
		"is_dll":             {Signatures: []ModuleSignature{{}}, ReturnType: ModuleInteger},
		"is_dotnet":          {Signatures: []ModuleSignature{{}}, ReturnType: ModuleInteger},
		"locale":             {Signatures: []ModuleSignature{{Arguments: []ModuleValueType{ModuleInteger}}}, ReturnType: ModuleInteger},
		"language":           {Signatures: []ModuleSignature{{Arguments: []ModuleValueType{ModuleInteger}}}, ReturnType: ModuleInteger},
		"rich_signature.version": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleInteger}},
				{Arguments: []ModuleValueType{ModuleInteger, ModuleInteger}},
			},
			ReturnType: ModuleInteger,
		},
		"rich_signature.toolid": {
			Signatures: []ModuleSignature{
				{Arguments: []ModuleValueType{ModuleInteger}},
				{Arguments: []ModuleValueType{ModuleInteger, ModuleInteger}},
			},
			ReturnType: ModuleInteger,
		},
	}}
}

// peIsDLL reads the cached header or the supplied host snapshot. It doesn't
// need import or export metadata. Libyara returns the masked flag value (0 or 0x2000).
func (i *Interpreter) peIsDLL() ModuleValue {
	if i.currentCompiledRule == nil || !i.currentCompiledRule.nativePE {
		return ModuleValue{}
	}
	var characteristics ModuleValue
	if data, supplied := i.moduleData["pe"]; supplied {
		if data.object == nil {
			return ModuleValue{}
		}
		characteristics = data.object.fields["characteristics"]
	} else {
		image := loadPE(i.matchContext)
		if image.file == nil {
			return ModuleValue{}
		}
		characteristics = IntegerValue(int64(image.file.FileHeader.Characteristics))
	}
	if characteristics.Type != ModuleInteger {
		return ModuleValue{}
	}
	return IntegerValue(characteristics.Integer & int64(pe.CharacteristicsDLL))
}

// peIsBitness classifies the optional-header format, independently of the
// machine type and COFF flags. Host snapshots must supply a recognized magic.
func (i *Interpreter) peIsBitness(want64 bool) ModuleValue {
	if i.currentCompiledRule == nil || !i.currentCompiledRule.nativePE {
		return ModuleValue{}
	}
	var magic ModuleValue
	if data, supplied := i.moduleData["pe"]; supplied {
		if data.object == nil {
			return ModuleValue{}
		}
		magic = data.object.fields["opthdr_magic"]
	} else {
		image := loadPE(i.matchContext)
		if image.file == nil {
			return ModuleValue{}
		}
		magic = IntegerValue(int64(image.file.OptionalHeader.Magic))
	}
	if magic.Type != ModuleInteger || (magic.Integer != int64(pe.OptionalHeaderMagicPE32) && magic.Integer != int64(pe.OptionalHeaderMagicPE32P)) {
		return ModuleValue{}
	}
	if (magic.Integer == int64(pe.OptionalHeaderMagicPE32P)) == want64 {
		return IntegerValue(1)
	}
	return IntegerValue(0)
}

// Nil callbacks are reserved for the unmodified built-in registration.
func isNativePEFunction(module Module, name string, function ModuleFunction) bool {
	builtin, ok := peNativeFunctions[name]
	return ok && module.Name == "pe" &&
		(module.Schema == peSchema || reflect.DeepEqual(module.Schema, peSchema)) &&
		reflect.DeepEqual(function, builtin)
}

// Preserve loading of programs emitted with earlier native PE schemas.
// Match complete schemas so unrelated host modules named pe remain custom.
func isNativePESchema(schema *ModuleSchema) bool {
	if schema == nil {
		return false
	}
	if schema == peSchema || reflect.DeepEqual(schema, peSchema) {
		return true
	}
	for _, legacy := range legacyPESchemas() {
		if reflect.DeepEqual(schema, legacy) {
			return true
		}
	}
	return false
}

func newPESchema() *ModuleSchema {
	fields := map[string]ModuleField{}
	for name := range strings.FieldsSeq(`is_pe machine number_of_sections timestamp
		pointer_to_symbol_table number_of_symbols size_of_optional_header characteristics
		entry_point entry_point_raw image_base number_of_rva_and_sizes opthdr_magic
		size_of_code size_of_initialized_data size_of_uninitialized_data base_of_code base_of_data
		section_alignment file_alignment win32_version_value size_of_image size_of_headers
		checksum subsystem dll_characteristics size_of_stack_reserve size_of_stack_commit
		size_of_heap_reserve size_of_heap_commit loader_flags`) {
		fields[name] = ModuleField{Kind: ModuleInteger}
	}
	version := &ModuleSchema{Fields: map[string]ModuleField{
		"major": {Kind: ModuleInteger}, "minor": {Kind: ModuleInteger},
	}}
	for _, name := range []string{"linker_version", "os_version", "image_version", "subsystem_version"} {
		fields[name] = ModuleField{Kind: ModuleStruct, Struct: version}
	}
	section := &ModuleSchema{Fields: map[string]ModuleField{
		"name": {Kind: ModuleString}, "full_name": {Kind: ModuleString},
	}}
	for name := range strings.FieldsSeq(`characteristics virtual_address virtual_size
		raw_data_offset raw_data_size pointer_to_relocations pointer_to_line_numbers
		number_of_relocations number_of_line_numbers`) {
		section.Fields[name] = ModuleField{Kind: ModuleInteger}
	}
	fields["sections"] = ModuleField{Kind: ModuleArray, Element: &ModuleField{Kind: ModuleStruct, Struct: section}}
	fields["data_directories"] = ModuleField{Kind: ModuleArray, Element: &ModuleField{Kind: ModuleStruct,
		Struct: &ModuleSchema{Fields: map[string]ModuleField{
			"virtual_address": {Kind: ModuleInteger}, "size": {Kind: ModuleInteger},
		}},
	}}
	for name, number := range peConstants {
		value := IntegerValue(number)
		fields[name] = ModuleField{Kind: ModuleInteger, Constant: &value}
	}
	return &ModuleSchema{Fields: fields}
}

func peVersion(major, minor uint16) ModuleValue {
	return peStruct(map[string]ModuleValue{"major": IntegerValue(int64(major)), "minor": IntegerValue(int64(minor))})
}

// loadPE uses file offsets even for block scans. Only the block at file offset
// zero can contain the headers; disjoint blocks are not concatenated. Reader
// scans supply their retained header and the actual file size separately.
func loadPE(ctx *MatchContext) *peImage {
	if ctx != nil && ctx.moduleCache != nil {
		if ctx.moduleCache.pe == nil {
			ctx.moduleCache.pe = parsePE(ctx)
		}
		return ctx.moduleCache.pe
	}
	return parsePE(ctx)
}

func parsePE(ctx *MatchContext) *peImage {
	if ctx == nil {
		return notPE
	}
	data := peScanData(ctx)
	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return notPE
	}
	file, err := pe.New(data)
	if err != nil {
		return notPE
	}
	// libyara requires a complete standard optional header, even if the file
	// declares fewer directories. go-pe also supports shorter valid headers.
	optionalSize := uint64(224)
	if file.Is64Bit() {
		optionalSize = 240
	}
	if uint64(file.DOSHeader.AddressOfNewEXEHeader)+24+optionalSize > uint64(len(data)) {
		return notPE
	}
	declaredExtent, declaredExtentValid := file.DeclaredExtent()
	// libyara exposes and maps at most 96 sections, while go-pe validates up
	// to 256. Keep the declared number_of_sections unchanged.
	file.Sections = file.Sections[:min(len(file.Sections), peSectionExposureLimit)]
	image := peFields(file, data, ctx)
	image.declaredExtent = declaredExtent
	image.declaredExtentValid = declaredExtentValid
	return image
}

func peCancelDone(ctx *MatchContext) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.cancelDone
}

// peImage owns one scan's parsed metadata and lazily constructed module values.
// Imports and exports load independently through the context. Clearing that
// context also releases input that has not been parsed.
type peImage struct {
	object                *moduleObject
	file                  *pe.File
	context               *MatchContext
	imports               *peImportData
	exports               *peExportData
	resources             *peResourceData
	versionInfo           *peVersionData
	rich                  *peRichData
	debug                 *peDebugData
	signatures            *peSignatureData
	names                 []string
	fileSize              int64
	entryPoint            int64
	declaredExtent        uint64
	declaredExtentValid   bool
	overlay               ModuleValue
	sections              ModuleValue
	directories           ModuleValue
	versions              [4]ModuleValue
	calculatedChecksum    ModuleValue
	calculatedChecksumSet bool
}

func peFields(file *pe.File, data []byte, ctx *MatchContext) *peImage {
	// Keep the snapshot independent of the caller's buffer. Section names in
	// YARA preserve embedded NULs, unlike go-pe's normalized Name field.
	var names []string
	sectionStart := uint64(file.DOSHeader.AddressOfNewEXEHeader) + 24 + uint64(file.FileHeader.SizeOfOptionalHeader)
	for i := range file.Sections {
		start := sectionStart + uint64(i)*40
		raw := bytes.TrimRight(data[start:start+8], "\x00")
		if string(raw) == file.Sections[i].Name {
			continue
		}
		if names == nil {
			names = make([]string, len(file.Sections))
			for j := range names {
				names[j] = file.Sections[j].Name
			}
		}
		names[i] = string(raw)
	}
	var fileSize int64
	if ctx != nil {
		fileSize = ctx.FileSize
	}
	image := &peImage{
		file:       file,
		context:    ctx,
		names:      names,
		fileSize:   fileSize,
		entryPoint: peRVAToOffset(file, file.OptionalHeader.AddressOfEntryPoint, fileSize),
	}
	if ctx != nil {
		ctx.EntryPoint = image.entryPoint
		ctx.HasEntryPoint = true
		ctx.entryPointChecked = true
	}
	image.object = peLazyStruct(image.field).object
	return image
}

func (image *peImage) field(name string) ModuleValue {
	file := image.file
	coff, opt := &file.FileHeader, &file.OptionalHeader
	switch name {
	case "number_of_imports", "number_of_imported_functions", "import_details":
		return image.importField(name)
	case "number_of_exports", "export_details", "export_timestamp", "dll_name":
		return image.exportField(name)
	case "is_signed", "number_of_signatures", "signatures":
		return image.signatureField(name)
	case "resource_timestamp", "resource_version", "number_of_resources", "resources":
		return image.resourceField(name)
	case "version_info", "version_info_list", "number_of_version_infos":
		return image.versionInfoField(name)
	case "rich_signature":
		return image.richField()
	case "pdb_path":
		return image.pdbPathField()
	case "declared_extent", "input_truncated":
		return image.extentField(name)
	case "is_pe":
		return IntegerValue(1)
	case "machine":
		return IntegerValue(int64(coff.Machine))
	case "number_of_sections":
		return IntegerValue(int64(coff.NumberOfSections))
	case "timestamp":
		return IntegerValue(int64(coff.TimeDateStamp))
	case "pointer_to_symbol_table":
		return IntegerValue(int64(coff.PointerToSymbolTable))
	case "number_of_symbols":
		return IntegerValue(int64(coff.NumberOfSymbols))
	case "size_of_optional_header":
		return IntegerValue(int64(coff.SizeOfOptionalHeader))
	case "characteristics":
		return IntegerValue(int64(coff.Characteristics))
	case "entry_point":
		return IntegerValue(image.entryPoint)
	case "entry_point_raw":
		return IntegerValue(int64(opt.AddressOfEntryPoint))
	case "image_base":
		return peInteger(opt.ImageBase)
	case "number_of_rva_and_sizes":
		return IntegerValue(int64(opt.NumberOfRvaAndSizes))
	case "opthdr_magic":
		return IntegerValue(int64(opt.Magic))
	case "size_of_code":
		return IntegerValue(int64(opt.SizeOfCode))
	case "size_of_initialized_data":
		return IntegerValue(int64(opt.SizeOfInitializedData))
	case "size_of_uninitialized_data":
		return IntegerValue(int64(opt.SizeOfUninitializedData))
	case "base_of_code":
		return IntegerValue(int64(opt.BaseOfCode))
	case "section_alignment":
		return IntegerValue(int64(opt.SectionAlignment))
	case "file_alignment":
		return IntegerValue(int64(opt.FileAlignment))
	case "linker_version":
		if image.versions[0].Type == ModuleUndefined {
			image.versions[0] = peVersion(uint16(opt.MajorLinkerVersion), uint16(opt.MinorLinkerVersion))
		}
		return image.versions[0]
	case "os_version":
		if image.versions[1].Type == ModuleUndefined {
			image.versions[1] = peVersion(opt.MajorOperatingSystemVersion, opt.MinorOperatingSystemVersion)
		}
		return image.versions[1]
	case "image_version":
		if image.versions[2].Type == ModuleUndefined {
			image.versions[2] = peVersion(opt.MajorImageVersion, opt.MinorImageVersion)
		}
		return image.versions[2]
	case "subsystem_version":
		if image.versions[3].Type == ModuleUndefined {
			image.versions[3] = peVersion(opt.MajorSubsystemVersion, opt.MinorSubsystemVersion)
		}
		return image.versions[3]
	case "win32_version_value":
		return IntegerValue(int64(opt.Win32VersionValue))
	case "size_of_image":
		return IntegerValue(int64(opt.SizeOfImage))
	case "size_of_headers":
		return IntegerValue(int64(opt.SizeOfHeaders))
	case "checksum":
		return IntegerValue(int64(opt.CheckSum))
	case "subsystem":
		return IntegerValue(int64(opt.Subsystem))
	case "dll_characteristics":
		return IntegerValue(int64(opt.DllCharacteristics))
	case "size_of_stack_reserve":
		return peInteger(opt.SizeOfStackReserve)
	case "size_of_stack_commit":
		return peInteger(opt.SizeOfStackCommit)
	case "size_of_heap_reserve":
		return peInteger(opt.SizeOfHeapReserve)
	case "size_of_heap_commit":
		return peInteger(opt.SizeOfHeapCommit)
	case "loader_flags":
		return IntegerValue(int64(opt.LoaderFlags))
	case "base_of_data":
		if file.Is32Bit() {
			return IntegerValue(int64(opt.BaseOfData))
		}
	case "overlay":
		if image.overlay.Type == ModuleUndefined {
			image.overlay = image.overlayValue()
		}
		return image.overlay
	case "sections":
		if image.sections.Type == ModuleUndefined {
			values := make([]ModuleValue, len(file.Sections))
			for i := range file.Sections {
				values[i] = peSectionFields(&file.Sections[i], image.sectionName(i), coff.PointerToSymbolTable != 0)
			}
			image.sections = peArray(values)
		}
		return image.sections
	case "data_directories":
		if image.directories.Type == ModuleUndefined {
			values := make([]ModuleValue, min(opt.NumberOfRvaAndSizes, pe.NumberOfDataDirectories))
			for i := range values {
				d := opt.DataDirectories[i]
				values[i] = peStruct(map[string]ModuleValue{
					"virtual_address": IntegerValue(int64(d.VirtualAddress)), "size": IntegerValue(int64(d.Size)),
				})
			}
			image.directories = peArray(values)
		}
		return image.directories
	}
	return ModuleValue{}
}

func peSectionFields(s *pe.Section, name string, hasSymbols bool) ModuleValue {
	fullName := StringValue(name)
	if hasSymbols && strings.HasPrefix(name, "/") {
		fullName = StringValue(s.Name)
		for _, b := range []byte(s.Name) {
			if b < 0x20 || b > 0x7e {
				fullName = ModuleValue{}
				break
			}
		}
	}
	return peLazyStruct(func(field string) ModuleValue {
		switch field {
		case "name":
			return StringValue(name)
		case "full_name":
			return fullName
		case "characteristics":
			return IntegerValue(int64(s.Characteristics))
		case "virtual_address":
			return IntegerValue(int64(s.VirtualAddress))
		case "virtual_size":
			return IntegerValue(int64(s.VirtualSize))
		case "raw_data_offset":
			return IntegerValue(int64(s.PointerToRawData))
		case "raw_data_size":
			return IntegerValue(int64(s.SizeOfRawData))
		case "pointer_to_relocations":
			return IntegerValue(int64(s.PointerToRelocations))
		case "pointer_to_line_numbers":
			return IntegerValue(int64(s.PointerToLinenumbers))
		case "number_of_relocations":
			return IntegerValue(int64(s.NumberOfRelocations))
		case "number_of_line_numbers":
			return IntegerValue(int64(s.NumberOfLinenumbers))
		}
		return ModuleValue{}
	})
}

// peRVAToOffset implements libyara's file mapping policy. It deliberately does
// not use go-pe's RVA mapper: YARA aligns raw offsets down, chooses the highest
// covering section RVA (the last on ties), and maps bytes before the first
// section directly. An unmapped RVA returns -1.
func peRVAToOffset(file *pe.File, addressRVA uint32, fileSize int64) int64 {
	return peRVAToOffset64(file, uint64(addressRVA), fileSize)
}

func peRVAToOffset64(file *pe.File, addressRVA uint64, fileSize int64) int64 {
	return peRVAToOffsetExtents(peRVAMapping{
		count: len(file.Sections), fileAlignment: file.OptionalHeader.FileAlignment,
		sectionAlignment: file.OptionalHeader.SectionAlignment, fileSize: fileSize, rva: addressRVA,
		section: func(index int) (peSectionExtent, bool) {
			section := &file.Sections[index]
			return peSectionExtent{
				virtualAddress: section.VirtualAddress,
				virtualSize:    section.VirtualSize,
				rawDataOffset:  section.PointerToRawData,
				rawDataSize:    section.SizeOfRawData,
			}, true
		},
	})
}

type peSectionExtent struct {
	virtualAddress uint32
	virtualSize    uint32
	rawDataOffset  uint32
	rawDataSize    uint32
}

type peRVAMapping struct {
	section          func(int) (peSectionExtent, bool)
	count            int
	fileAlignment    uint32
	sectionAlignment uint32
	fileSize         int64
	rva              uint64
}

// peRVAToOffsetExtents is the shared mapping policy for parsed files and host
// snapshots. A false section record means the host metadata is incomplete and
// makes the mapping undefined rather than falling back to file parsing.
func peRVAToOffsetExtents(mapping peRVAMapping) int64 {
	if mapping.fileSize <= 0 {
		return -1
	}
	lowest := uint64(math.MaxUint32)
	var address, offset, size uint64
	for index := 0; index < mapping.count; index++ {
		current, ok := mapping.section(index)
		if !ok {
			return -1
		}
		va := uint64(current.virtualAddress)
		lowest = min(lowest, va)
		if mapping.rva < va || mapping.rva-va >= uint64(max(current.virtualSize, current.rawDataSize)) || va < address {
			continue
		}
		address, offset, size = va, uint64(current.rawDataOffset), uint64(current.rawDataSize)
		if alignment := uint64(min(mapping.fileAlignment, 0x200)); alignment != 0 {
			offset -= offset % alignment
		}
		if mapping.sectionAlignment >= 0x1000 {
			offset &^= 0x1ff
		}
	}
	if mapping.rva < lowest {
		address, offset, size = 0, 0, uint64(mapping.fileSize) //checkednarrow:ignore scan sizes are nonnegative
	}
	if mapping.rva < address || mapping.rva-address >= size || offset+mapping.rva-address >= uint64(mapping.fileSize) {
		return -1
	}
	return int64(offset + mapping.rva - address) //checkednarrow:ignore bounded by nonnegative fileSize
}

// peInteger preserves unsigned header bits, including libyara's reserved
// undefined sentinel. Only PE32+ fields can hold this 64-bit value.
func peInteger(value uint64) ModuleValue {
	if value == 0xfffabadafabadaff {
		return ModuleValue{}
	}
	return IntegerValue(int64(value)) //checkednarrow:ignore intentional YARA bit interpretation
}

func (i *Interpreter) evaluatePE(name string, moduleArgs []ModuleValue) ModuleValue {
	var result ModuleValue
	switch name {
	case "pe.is_32bit", "pe.is_64bit":
		result = i.peIsBitness(name == "pe.is_64bit")
	case "pe.is_dll":
		result = i.peIsDLL()
	case "pe.is_dotnet":
		result = i.peIsDotNet()
	case "pe.imphash":
		result = i.peImphash()
	case "pe.section_index":
		result = i.peSectionIndex(moduleArgs)
	case "pe.rva_to_offset":
		result = i.peRVAToOffsetQuery(moduleArgs)
	case "pe.calculate_checksum":
		result = i.peCalculateChecksum()
	case "pe.imports":
		result = i.peImports(moduleArgs)
	case "pe.exports", "pe.exports_index":
		result = i.peExports(moduleArgs, name == "pe.exports_index")
	case "pe.locale", "pe.language":
		result = i.peLocaleQuery(moduleArgs, name == "pe.language")
	case "pe.rich_signature.version", "pe.rich_signature.toolid":
		result = i.peRichQuery(moduleArgs, name == "pe.rich_signature.toolid")
	}
	return result
}

func peEntryPoint(ctx *MatchContext) (int64, bool) {
	if img := loadPE(ctx); img != nil && img != notPE {
		return img.entryPoint, true
	}
	return 0, false
}

func peModuleValue(ctx *MatchContext) ModuleValue {
	return ModuleValue{Type: ModuleStruct, object: loadPE(ctx).object}
}
