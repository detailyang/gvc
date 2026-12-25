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

// LinkType names a single strategy in the cache/workspace link fallback chain.
type LinkType string

const (
	TypeReflink  LinkType = "reflink"
	TypeHardlink LinkType = "hardlink"
	TypeCopy     LinkType = "copy"
)

// DefaultTypes is the default fallback chain: zero-copy CoW reflink where the
// filesystem supports it, falling back to read-only (0444) hardlink on the same
// filesystem to avoid doubling disk usage, and finally atomic copy across
// devices or when links are unavailable.
var DefaultTypes = []LinkType{TypeReflink, TypeHardlink, TypeCopy}

// Store manages the content-addressed local cache:
// <root>/files/md5/<2-hex>/<30-hex>[.dir]
type Store struct {
	Root string

	// Types defines the ordered fallback chain for PutFile and CheckoutFile.
	// When empty, DefaultTypes ("reflink,hardlink,copy") is used.
	Types []LinkType
}

// EffectiveTypes returns the active strategy chain in priority order.
func (s *Store) EffectiveTypes() []LinkType {
	if len(s.Types) > 0 {
		return s.Types
	}
	return DefaultTypes
}

// TypeString formats the active strategy chain as a comma-separated string.
func (s *Store) TypeString() string {
	ts := s.EffectiveTypes()
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = string(t)
	}
	return strings.Join(parts, ",")
}

// SetType configures the link strategy from a comma-separated list
// (e.g. "reflink,hardlink,copy", "hardlink,copy", or "copy").
// Empty input resets to DefaultTypes ("reflink,hardlink,copy").
func (s *Store) SetType(spec string) {
	if strings.TrimSpace(spec) == "" {
		s.Types = nil
		return
	}
	var parsed []LinkType
	seen := map[LinkType]bool{}
	for _, raw := range strings.Split(spec, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case string(TypeReflink):
			if !seen[TypeReflink] {
				parsed = append(parsed, TypeReflink)
				seen[TypeReflink] = true
			}
		case string(TypeHardlink):
			if !seen[TypeHardlink] {
				parsed = append(parsed, TypeHardlink)
				seen[TypeHardlink] = true
			}
		case string(TypeCopy):
			if !seen[TypeCopy] {
				parsed = append(parsed, TypeCopy)
				seen[TypeCopy] = true
			}
		}
	}
	if len(parsed) == 0 {
		s.Types = nil
		return
	}
	s.Types = parsed
}

// Open opens (or prepares) the cache directory for repoRoot.
// Precedence: explicit cacheDir > GVC_CACHE_DIR > <repoRoot>/.gvc/cache.
func Open(repoRoot, cacheDir string) *Store {
	if cacheDir == "" {
		cacheDir = strings.TrimSpace(os.Getenv("GVC_CACHE_DIR"))
	}
	if cacheDir == "" {
		cacheDir = filepath.Join(repoRoot, ".gvc", "cache")
	} else if !filepath.IsAbs(cacheDir) && repoRoot != "" {
		cacheDir = filepath.Join(repoRoot, cacheDir)
	}
	return &Store{Root: cacheDir}
}

// ObjectPath returns the canonical cache file path for an MD5 hash (or <md5>.dir).
func (s *Store) ObjectPath(hash string) (string, error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return filepath.Join(s.Root, "files", "md5", clean[:2], clean[2:]), nil
}

// LegacyObjectPath returns the legacy flat cache path (<root>/<2-hex>/<30-hex>).
func (s *Store) LegacyObjectPath(hash string) (string, error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return filepath.Join(s.Root, clean[:2], clean[2:]), nil
}

// Lookup returns the existing cache file path (checking files/md5 first, then legacy flat layout).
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

// hashFile computes the MD5 hex digest and byte size of path without copying it.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := md5.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// PutFile stores srcPath into the CAS cache atomically, returning its MD5 hex
// and size. It follows Store.EffectiveTypes() (reflink -> read-only hardlink ->
// copy) so adding workspace files does not double local disk usage.
func (s *Store) PutFile(srcPath string) (string, int64, error) {
	hash, size, err := hashFile(srcPath)
	if err != nil {
		return "", 0, err
	}
	dst, err := s.ObjectPath(hash)
	if err != nil {
		return "", 0, err
	}
	if dstInfo, err := os.Stat(dst); err == nil {
		// Cache object already exists. If zero-copy linking is enabled and
		// srcPath is a separate physical copy, relink srcPath to dst so
		// duplicate disk blocks are reclaimed immediately.
		if srcInfo, sErr := os.Stat(srcPath); sErr == nil && !os.SameFile(srcInfo, dstInfo) {
			s.tryDeduplicateWorkspace(dst, srcPath)
		}
		return hash, size, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", 0, err
	}

	for _, lt := range s.EffectiveTypes() {
		switch lt {
		case TypeReflink:
			if err := reflinkFile(srcPath, dst, 0o444); err == nil {
				return hash, size, nil
			} else if _, stErr := os.Stat(dst); stErr == nil {
				return hash, size, nil
			}
		case TypeHardlink:
			if err := hardlinkIntoCache(srcPath, dst); err == nil {
				return hash, size, nil
			} else if _, stErr := os.Stat(dst); stErr == nil {
				return hash, size, nil
			}
		case TypeCopy:
			f, err := os.Open(srcPath)
			if err != nil {
				return "", 0, err
			}
			defer f.Close()
			return s.PutReader(f, hash)
		}
	}

	// Final fallback if the configured list had no copy entry and links failed.
	f, err := os.Open(srcPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return s.PutReader(f, hash)
}

func hardlinkIntoCache(srcPath, dstPath string) error {
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".gvc-hl-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpName)
	defer func() { _ = os.Remove(tmpName) }()

	if err := os.Link(srcPath, tmpName); err != nil {
		return err
	}
	// Protect the shared inode as read-only (0444) so accidental in-place edits
	// fail with EACCES instead of silently corrupting the CAS object.
	_ = os.Chmod(tmpName, 0o444)
	if err := os.Rename(tmpName, dstPath); err != nil {
		if _, stErr := os.Stat(dstPath); stErr == nil {
			return nil
		}
		return err
	}
	return nil
}

// tryDeduplicateWorkspace replaces wsPath atomically with a reflink or
// read-only hardlink to the existing cache object cachePath when permitted by
// Store.EffectiveTypes(). Failures are non-fatal (wsPath stays intact).
func (s *Store) tryDeduplicateWorkspace(cachePath, wsPath string) {
	for _, lt := range s.EffectiveTypes() {
		switch lt {
		case TypeReflink:
			if err := reflinkFile(cachePath, wsPath, 0o644); err == nil {
				return
			}
		case TypeHardlink:
			_ = os.Chmod(cachePath, 0o444)
			tmp, err := os.CreateTemp(filepath.Dir(wsPath), ".gvc-dedup-*.tmp")
			if err != nil {
				return
			}
			tmpName := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			if err := os.Link(cachePath, tmpName); err != nil {
				return
			}
			if err := os.Rename(tmpName, wsPath); err != nil {
				_ = os.Remove(tmpName)
				return
			}
			return
		case TypeCopy:
			return
		}
	}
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

// CheckoutFile materializes a cached object to dstPath following
// Store.EffectiveTypes() (default: reflink -> read-only hardlink -> copy).
// Cache integrity is verified before materializing so corrupt cache entries are
// never written into the workspace and Pull can self-heal.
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

	types := s.EffectiveTypes()
	// Verify integrity upfront when attempting zero-copy link strategies so
	// corrupt cache objects are rejected before touching dstPath.
	verified := false
	verifyOnce := func() error {
		if verified {
			return nil
		}
		if err := verifyFile(src, hash); err != nil {
			return err
		}
		verified = true
		return nil
	}

	removeExisting := func() error {
		if _, err := os.Lstat(dstPath); err == nil {
			if err := os.Remove(dstPath); err != nil {
				// Windows refuses to unlink read-only files; retry after chmod.
				_ = os.Chmod(dstPath, 0o644)
				if err := os.Remove(dstPath); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for _, lt := range types {
		switch lt {
		case TypeReflink:
			if err := verifyOnce(); err != nil {
				return err
			}
			if err := reflinkFile(src, dstPath, 0o644); err == nil {
				return nil
			}
		case TypeHardlink:
			if err := verifyOnce(); err != nil {
				return err
			}
			// Keep the shared inode read-only (0444) to prevent accidental
			// in-place edits from silently corrupting the cache object.
			_ = os.Chmod(src, 0o444)
			if dstInfo, err := os.Lstat(dstPath); err == nil {
				if srcInfo, sErr := os.Stat(src); sErr == nil && os.SameFile(srcInfo, dstInfo) {
					return nil
				}
			}
			if err := removeExisting(); err != nil {
				return err
			}
			if err := os.Link(src, dstPath); err == nil {
				return nil
			}
		case TypeCopy:
			if err := removeExisting(); err != nil {
				return err
			}
			return copyFileAtomic(src, dstPath, hash)
		}
	}

	if err := removeExisting(); err != nil {
		return err
	}
	return copyFileAtomic(src, dstPath, hash)
}

func copyFileAtomic(src, dst, expectedHash string) error {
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

	h := md5.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), in); err != nil {
		_ = tmp.Close()
		return err
	}
	if expectedHash != "" {
		want := strings.TrimSuffix(expectedHash, ".dir")
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			_ = tmp.Close()
			return fmt.Errorf("cache object %s is corrupt (md5 %s): %w", expectedHash, got, ErrObjectCorrupt)
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return os.Rename(tmpName, dst)
}

// ErrObjectNotFound is wrapped by operations that need a cache object which is
// absent locally (as opposed to present but corrupt).
var ErrObjectNotFound = errors.New("object not found in local cache")

// ErrObjectCorrupt is wrapped when a cache object exists but its content does
// not match its hash.
var ErrObjectCorrupt = errors.New("object corrupt in local cache")

func verifyFile(path, hash string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.TrimSuffix(hash, ".dir") {
		return fmt.Errorf("object %s is corrupt (md5 %s): %w", hash, got, ErrObjectCorrupt)
	}
	return nil
}

// Verify recomputes the MD5 of a cached object and compares it with its hash.
func (s *Store) Verify(hash string) error {
	p, ok, err := s.Lookup(hash)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s: %w", hash, ErrObjectNotFound)
	}
	return verifyFile(p, hash)
}

// Object describes one content-addressed file in the cache.
type Object struct {
	Hash string
	Path string
	Size int64
}

// Walk visits every object file in the cache, covering both the canonical layout
// (files/md5/<2>/<30>) and the legacy flat layout (<2>/<30>). Temporary
// files and unknown entries are skipped.
func (s *Store) Walk(fn func(Object) error) error {
	if err := walkObjectLayout(filepath.Join(s.Root, "files", "md5"), fn); err != nil {
		return err
	}
	return walkObjectLayout(s.Root, fn)
}

func walkObjectLayout(layoutRoot string, fn func(Object) error) error {
	entries, err := os.ReadDir(layoutRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, de := range entries {
		prefix := de.Name()
		if !de.IsDir() || len(prefix) != 2 || !isHexString(prefix) {
			continue
		}
		dir := filepath.Join(layoutRoot, prefix)
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, fe := range files {
			if fe.IsDir() {
				continue
			}
			name := fe.Name()
			base := strings.TrimSuffix(name, ".dir")
			if len(base) != 30 || !isHexString(base) {
				continue
			}
			info, err := fe.Info()
			if err != nil {
				continue
			}
			if err := fn(Object{Hash: prefix + name, Path: filepath.Join(dir, name), Size: info.Size()}); err != nil {
				return err
			}
		}
	}
	return nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return len(s) > 0
}

// Remove deletes an object from the cache (3.x and legacy locations) and
// reports the number of bytes freed.
func (s *Store) Remove(hash string) (int64, bool, error) {
	p3, err := s.ObjectPath(hash)
	if err != nil {
		return 0, false, err
	}
	pl, err := s.LegacyObjectPath(hash)
	if err != nil {
		return 0, false, err
	}
	var freed int64
	removed := false
	for _, p := range []string{p3, pl} {
		st, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return freed, removed, err
		}
		if err := os.Remove(p); err != nil {
			_ = os.Chmod(p, 0o644)
			if err := os.Remove(p); err != nil {
				return freed, removed, err
			}
		}
		freed += st.Size()
		removed = true
	}
	return freed, removed, nil
}
