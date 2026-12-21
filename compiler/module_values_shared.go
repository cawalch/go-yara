package compiler

func peStruct(fields map[string]ModuleValue) ModuleValue {
	return ModuleValue{Type: ModuleStruct, object: &moduleObject{kind: ModuleStruct, fields: fields}}
}

func peArray(elements []ModuleValue) ModuleValue {
	return ModuleValue{Type: ModuleArray, object: &moduleObject{kind: ModuleArray, elements: elements}}
}

func peLazyStruct(field func(string) ModuleValue) ModuleValue {
	return ModuleValue{Type: ModuleStruct, object: &moduleObject{kind: ModuleStruct, field: field}}
}

func peScanData(ctx *MatchContext) []byte {
	if ctx == nil {
		return nil
	}
	if ctx.Data != nil {
		return ctx.Data
	}
	for _, block := range ctx.Blocks {
		if block.Base == 0 {
			return block.Data
		}
	}
	return nil
}

// peFullScanData returns the full contiguous offset-0 scan bytes only when
// they cover the complete known input length. Whole-file PE hashes and
// checksums require this contract instead of hashing a bounded stream prefix
// or a segmented block subset.
func peFullScanData(ctx *MatchContext) ([]byte, bool) {
	if ctx == nil || ctx.FileSize <= 0 {
		return nil, false
	}
	data := peScanData(ctx)
	if int64(len(data)) != ctx.FileSize {
		return nil, false
	}
	return data, true
}
