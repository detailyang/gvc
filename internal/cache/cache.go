package cache

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Store manages the DVC 3.x-compatible content-addressed local cache:
// <root>/files/md5/<2-hex>/<30-hex>[.dir]
type Store struct {
	Root string
}

// Open opens (or prepares) the cache directory for repoRoot.
// Precedence: explicit cacheDir > GVC_CACHE_DIR > <repoRoot>/.dvc/cache.
func Open(repoRoot, cacheDir string) *Store {
	if cacheDir == "" {
		cacheDir = strings.TrimSpace(os.Getenv("GVC_CACHE_DIR"))
	}
	if cacheDir == "" {
		cacheDir = filepath.Join(repoRoot, ".dvc", "cache")
	} else if !filepath.IsAbs(cacheDir) && repoRoot != "" {
		cacheDir = filepath.Join(repoRoot, cacheDir)
	}
	return &Store{Root: cacheDir}
}

// ObjectPath returns the DVC 3.x cache file path for an MD5 hash (or <md5>.dir).
func (s *Store) ObjectPath(hash string) (string, error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return filepath.Join(s.Root, "files", "md5", clean[:2], clean[2:]), nil
}

// LegacyObjectPath returns the DVC 2.x cache path (<root>/<2-hex>/<30-hex>).
func (s *Store) LegacyObjectPath(hash string) (string, error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return filepath.Join(s.Root, clean[:2], clean[2:]), nil
}

// Lookup returns the existing cache file path (checking DVC 3.x first, then legacy 2.x).
func (s *Store) Lookup(hash string) (string, bool, error) {
	p, err := s.ObjectPath(hash)
	if err != nil {
		return "", false, err
	}
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p, true, nil
	}
	lp, err := s.LegacyObjectPath(hash)
	if err != nil {
		return "", false, err
	}
	if st, err := os.Stat(lp); err == nil && !st.IsDir() {
		return lp, true, nil
	}
	return p, false, nil
}

// Has reports whether the hash exists in local cache.
func (s *Store) Has(hash string) bool {
	_, ok, err := s.Lookup(hash)
	return err == nil && ok
}

// PutFile copies srcPath into the CAS cache atomically, returning its MD5 hex and size.
func (s *Store) PutFile(srcPath string) (string, int64, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return s.PutReader(f, "")
}

// PutBytes writes raw bytes (e.g. a .dir manifest) into the CAS cache under the given hash.
// If expectedHash is empty, the MD5 of data is computed.
func (s *Store) PutBytes(data []byte, expectedHash string) (string, error) {
	sum := md5.Sum(data)
	actual := hex.EncodeToString(sum[:])
	targetHash := actual
	if expectedHash != "" {
		want := strings.TrimSuffix(expectedHash, ".dir")
		if want != actual {
			return "", fmt.Errorf("cache integrity mismatch: expected %s, got %s", want, actual)
		}
		targetHash = expectedHash
	}
	dst, err := s.ObjectPath(targetHash)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(dst); err == nil {
		return targetHash, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gvc-obj-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpName, 0o444); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		// Another worker may have raced and committed the same immutable blob.
		if _, stErr := os.Stat(dst); stErr == nil {
			return targetHash, nil
		}
		return "", err
	}
	return targetHash, nil
}

// PutReader streams r into a temp file, verifies/computes MD5, and commits it atomically.
// If expectedHash is non-empty (e.g. "<md5>" or "<md5>.dir"), it verifies the digest.
func (s *Store) PutReader(r io.Reader, expectedHash string) (string, int64, error) {
	tmpDir := filepath.Join(s.Root, "files", "md5", ".tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(tmpDir, "gvc-*.tmp")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	h := md5.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}

	actual := hex.EncodeToString(h.Sum(nil))
	targetHash := actual
	if expectedHash != "" {
		want := strings.TrimSuffix(expectedHash, ".dir")
		if want != actual {
			return "", 0, fmt.Errorf("md5 mismatch for %s: got %s", expectedHash, actual)
		}
		targetHash = expectedHash
	}

	dst, err := s.ObjectPath(targetHash)
	if err != nil {
		return "", 0, err
	}
	if _, err := os.Stat(dst); err == nil {
		return targetHash, n, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", 0, err
	}
	_ = os.Chmod(tmpName, 0o444)
	if err := os.Rename(tmpName, dst); err != nil {
		if _, stErr := os.Stat(dst); stErr == nil {
			return targetHash, n, nil
		}
		return "", 0, err
	}
	return targetHash, n, nil
}

// CheckoutFile materializes a cached object to dstPath. It tries hardlink first
// (fast, zero-copy) and falls back to copy across filesystems.
func (s *Store) CheckoutFile(hash, dstPath string) error {
	src, ok, err := s.Lookup(hash)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("object %s not found in local cache", hash)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	// Remove existing destination (even if read-only from prior hardlink).
	if _, err := os.Lstat(dstPath); err == nil {
		_ = os.Chmod(dstPath, 0o644)
		if err := os.Remove(dstPath); err != nil {
			return err
		}
	}
	if err := os.Link(src, dstPath); err == nil {
		return nil
	}
	return copyFileAtomic(src, dstPath)
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gvc-co-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return os.Rename(tmpName, dst)
}
