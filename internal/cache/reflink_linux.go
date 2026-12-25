//go:build linux

package cache

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Linux FICLONE ioctl number (_IOW(0x94, 9, int)).
const ficlone = 0x40049409

// reflinkFile creates a copy-on-write clone of src at dst atomically via the
// Linux FICLONE ioctl (supported on Btrfs, XFS, bcachefs, etc.). On filesystems
// without reflink support (such as ext4) it returns an error so the caller can
// fall back to hardlink or copy.
func reflinkFile(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".gvc-rl-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, tmp.Fd(), ficlone, src.Fd())
	if errno != 0 {
		_ = tmp.Close()
		return errno
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
