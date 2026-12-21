//go:build goyara_no_pe || goyara_minimal

package compiler

import "github.com/cawalch/go-yara/semantic"

type peImage struct{}

var peSchema *ModuleSchema
var peSemanticType *semantic.TypeInfo

func peModule() Module                                            { return Module{} }
func isNativePESchema(*ModuleSchema) bool                         { return false }
func isNativePEFunction(Module, string, ModuleFunction) bool      { return false }
func peEntryPoint(*MatchContext) (int64, bool)                    { return 0, false }
func peModuleValue(*MatchContext) ModuleValue                     { return ModuleValue{} }
func (*Interpreter) evaluatePE(string, []ModuleValue) ModuleValue { return ModuleValue{} }
