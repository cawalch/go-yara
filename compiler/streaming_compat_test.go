package compiler

import "testing"

func TestStreamingConstructorsIgnoreProgramSettings(t *testing.T) {
	program := mustCompileStreamingProgram(t, `rule literal { strings: $a = "foo" condition: false }`)
	program.EnableStreaming(true)
	program.SetStreamingChunkSize(3)
	program.EnableStreamingEarlyTermination(false)

	for _, processor := range []*StreamingProcessor{
		NewStreamingProcessor(program),
		NewLiteralOccurrenceScanner(program),
	} {
		if processor.ChunkSize != defaultStreamingChunkSize || !processor.EarlyTermination {
			t.Fatal("per-scan processor inherited program streaming settings")
		}
		matches, err := processor.ProcessBytes(t.Context(), []byte("foo foo"))
		if err != nil {
			t.Fatal(err)
		}
		assertStreamingOffsets(t, matches, streamingOffsets{pattern: "$a", offsets: []int64{0, 4}})
		assertStreamingProgress(t, program, streamingProgressExpectation{})
	}
}
