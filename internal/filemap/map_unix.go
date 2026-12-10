//go:build unix

// Package filemap maps open regular files on supported platforms.
package filemap

import (
	"fmt"
	"math"
	"os"
	"sync"
	"syscall"
)

// Map creates a read-only mapping of a nonempty regular file.
func Map(file *os.File, size int64) ([]byte, func(), error) {
	if size <= 0 || size > int64(math.MaxInt) {
		return nil, nil, fmt.Errorf("invalid file size %d for mmap: %s", size, file.Name())
	}
	data, err := syscall.Mmap(int(file.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("mmap %s: %w", file.Name(), err)
	}
	cleanup := sync.OnceFunc(func() { _ = syscall.Munmap(data) })
	return data, cleanup, nil
}
