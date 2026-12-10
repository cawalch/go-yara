//go:build unix

package fs

import (
	"fmt"
	"os"

	"github.com/cawalch/go-yara/internal/filemap"
)

func mapFileOS(filename string) ([]byte, func(), error) {
	file, err := os.Open(filename) // #nosec G304 - caller intentionally maps this path
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", filename, err)
	}
	if info.IsDir() {
		return nil, nil, fmt.Errorf("cannot mmap directory: %s", filename)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("cannot mmap non-regular file: %s", filename)
	}

	size := info.Size()
	if size == 0 {
		return []byte{}, func() {}, nil
	}
	return filemap.Map(file, size)
}
