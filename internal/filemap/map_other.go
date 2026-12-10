//go:build !unix

// Package filemap maps open regular files on supported platforms.
package filemap

import (
	"errors"
	"os"
)

// Map returns errors.ErrUnsupported on platforms without a mapping implementation.
func Map(_ *os.File, _ int64) ([]byte, func(), error) {
	return nil, nil, errors.ErrUnsupported
}
