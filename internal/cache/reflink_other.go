//go:build !linux

package cache

import (
	"errors"
	"os"
)

var errReflinkUnsupported = errors.New("reflink not supported on this platform")

func reflinkFile(_, _ string, _ os.FileMode) error {
	return errReflinkUnsupported
}
