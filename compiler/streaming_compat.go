package compiler

import (
	"context"
	"errors"
	"sync"
)

// Only the deprecated program-level streaming methods use this state.
// Full rule scans and per-scan literal processors are independent of it.
type legacyStreamingState struct {
	processor *StreamingProcessor
	enabled   bool
}

// NewStreamingProcessor creates a scanner for literal text occurrences.
//
// Deprecated: Use [NewLiteralOccurrenceScanner].
func NewStreamingProcessor(program *CompiledProgram) *StreamingProcessor {
	return NewLiteralOccurrenceScanner(program)
}

// streamingMu guards program streaming configuration and publication of the
// latest progress pointer. Programs may be shallow-copied or initialized
// without a constructor, so the lock lives outside the program. It is held
// only for configuration, scan setup, and progress snapshots.
var streamingMu sync.Mutex

// EnableStreaming enables or disables pattern-only streaming for future scans.
//
// Deprecated: Configure a [NewLiteralOccurrenceScanner] per active scan.
func (cp *CompiledProgram) EnableStreaming(enable bool) {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	cp.legacyStreaming.enabled = enable
	if enable && cp.legacyStreaming.processor == nil {
		cp.legacyStreaming.processor = NewLiteralOccurrenceScanner(cp)
	}
}

// IsStreamingEnabled reports whether streaming is enabled for future scans.
//
// Deprecated: Configure a [NewLiteralOccurrenceScanner] per active scan.
func (cp *CompiledProgram) IsStreamingEnabled() bool {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	return cp.legacyStreaming.enabled
}

// SetStreamingChunkSize sets the chunk size for future scans after the first
// call to EnableStreaming(true).
//
// Deprecated: Use [StreamingProcessor.SetChunkSize].
func (cp *CompiledProgram) SetStreamingChunkSize(chunkSize int) {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	if cp.legacyStreaming.processor != nil {
		cp.legacyStreaming.processor.SetChunkSize(chunkSize)
	}
}

// EnableStreamingEarlyTermination sets whether future scans stop after the
// first matching chunk, after the first call to EnableStreaming(true).
//
// Deprecated: Use [StreamingProcessor.EnableEarlyTermination].
func (cp *CompiledProgram) EnableStreamingEarlyTermination(enable bool) {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	if cp.legacyStreaming.processor != nil {
		cp.legacyStreaming.processor.EnableEarlyTermination(enable)
	}
}

// ProcessFileStreaming returns text-pattern matches from a file using chunked
// streaming. Concurrent calls use independent scan state and the configuration
// in effect when each call starts. Use ScanFile for full rule evaluation.
//
// Deprecated: Use [StreamingProcessor.ProcessFile] on a per-scan processor.
func (cp *CompiledProgram) ProcessFileStreaming(ctx context.Context, filename string) ([]StreamingMatch, error) {
	scan, err := cp.startStreamingScan()
	if err != nil {
		return nil, err
	}
	return scan.ProcessFile(ctx, filename)
}

// ProcessBytesStreaming returns text-pattern matches from byte data using
// chunked streaming. Concurrent calls use independent scan state and the
// configuration in effect when each call starts. Use Scan for full rule
// evaluation.
//
// Deprecated: Use [StreamingProcessor.ProcessBytes] on a per-scan processor.
func (cp *CompiledProgram) ProcessBytesStreaming(ctx context.Context, data []byte) ([]StreamingMatch, error) {
	scan, err := cp.startStreamingScan()
	if err != nil {
		return nil, err
	}
	return scan.ProcessBytes(ctx, data)
}

func (cp *CompiledProgram) startStreamingScan() (StreamingProcessor, error) {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	if !cp.legacyStreaming.enabled {
		return StreamingProcessor{}, errors.New("streaming is not enabled")
	}

	scan := *cp.legacyStreaming.processor
	scan.progress = &streamingProgress{}
	cp.legacyStreaming.processor.progress = scan.progress
	return scan, nil
}

// GetStreamingProgress returns progress for the most recently started scan,
// even if an earlier scan is still running.
//
// Deprecated: Use [StreamingProcessor.GetProgress] on the active processor.
func (cp *CompiledProgram) GetStreamingProgress() (processed, total int64, percent float64, matches int) {
	streamingMu.Lock()
	defer streamingMu.Unlock()
	if cp.legacyStreaming.processor != nil {
		return cp.legacyStreaming.processor.GetProgress()
	}
	return 0, 0, 0, 0
}
