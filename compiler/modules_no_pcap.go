//go:build goyara_no_pcap || goyara_minimal

package compiler

type pcapScanCache struct{}
type pcapHTTPView struct{}

var builtinPCAP Module
var pcapSchema *ModuleSchema

func nativePCAPSchema(*ModuleSchema) bool { return false }
func loadPCAP(*MatchContext) ModuleValue  { return ModuleValue{} }
