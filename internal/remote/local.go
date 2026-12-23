package remote

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Local is a filesystem local directory remote (external disk, NAS
// mount, or another checkout). Objects use the same relative layout as
// S3/GDrive remotes: files/md5/<2-hex>/<30-hex>[.dir], with legacy flat
// <2-hex>/<30-hex> objects readable as well.
type Local struct {
	rawURL string
	root   string
}

var _ Backend = (*Local)(nil)

// LocalPath reports whether raw denotes a local-directory remote and returns
// its path portion. Accepted forms: local://<path>, file://<path>, an absolute
// path, or a ./ ../ ~ relative path. Cloud URLs (s3://, gdrive://) are not
// local.
func LocalPath(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(s, "local://"):
		p := strings.TrimPrefix(s, "local://")
		return p, p != ""
	case strings.HasPrefix(s, "file://"):
		p := strings.TrimPrefix(s, "file://")
		return p, p != ""
	case strings.HasPrefix(s, "~/"):
		return s, true
	case filepath.IsAbs(s):
		return s, true
	case strings.HasPrefix(s, "./"), strings.HasPrefix(s, "../"):
		return s, true
	}
	return "", false
}

// IsLocalURL reports whether raw is a local-directory remote URL/path.
func IsLocalURL(raw string) bool {
	_, ok := LocalPath(raw)
	return ok
}

// NewLocal builds a local remote backend rooted at rawURL. Relative paths are
// resolved against repoRoot so committed .gvc/config entries stay portable.
func NewLocal(rawURL, repoRoot string) (*Local, error) {
	p, ok := LocalPath(rawURL)
	if !ok || strings.TrimSpace(p) == "" {
		return nil, fmt.Errorf("invalid local remote %q", rawURL)
	}
	if strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home for %q: %w", rawURL, err)
		}
		p = filepath.Join(home, p[2:])
	}
	if !filepath.IsAbs(p) {
		if repoRoot == "" {
			return nil, fmt.Errorf("relative local remote %q requires a repository root", rawURL)
		}
		p = filepath.Join(repoRoot, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, err
	}
	return &Local{rawURL: strings.TrimSpace(rawURL), root: abs}, nil
}

func (l *Local) Scheme() string     { return "local" }
func (l *Local) URL() string        { return l.rawURL }
func (l *Local) AuthSource() string { return "local-filesystem" }

// Root returns the absolute directory backing this remote.
func (l *Local) Root() string { return l.root }

func (l *Local) objectPath(hash string, legacy bool) (string, error) {
	prefix, name, err := casObjectPath(hash)
	if err != nil {
		return "", err
	}
	if legacy {
		return filepath.Join(l.root, prefix, name), nil
	}
	return filepath.Join(l.root, "files", "md5", prefix, name), nil
}

// Check verifies the remote directory is usable: either it exists as a
// directory or its parent does (the root itself is created on first push).
func (l *Local) Check(context.Context) error {
	st, err := os.Stat(l.root)
	if err == nil {
		if !st.IsDir() {
			return fmt.Errorf("local remote %s exists but is not a directory", l.root)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(l.root)
	if pst, perr := os.Stat(parent); perr == nil && pst.IsDir() {
		return nil
	}
	return fmt.Errorf("local remote %s does not exist and its parent %s is not a directory", l.root, parent)
}

func (l *Local) Exists(_ context.Context, hash string) (bool, error) {
	for _, legacy := range []bool{false, true} {
		p, err := l.objectPath(hash, legacy)
		if err != nil {
			return false, err
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

func (l *Local) Get(_ context.Context, hash string) (io.ReadCloser, error) {
	for _, legacy := range []bool{false, true} {
		p, err := l.objectPath(hash, legacy)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(p)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("local object %s not found under %s", hash, l.root)
}

// Put copies srcPath into the remote, verifying its MD5 against hash, writing
// through a temp file and committing read-only (0444) like the local cache.
func (l *Local) Put(ctx context.Context, hash string, srcPath string) error {
	if ok, err := l.Exists(ctx, hash); err != nil {
		return err
	} else if ok {
		return nil
	}
	dst, err := l.objectPath(hash, false)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".gvc-local-*.tmp")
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
	if err := tmp.Close(); err != nil {
		return err
	}
	want := strings.TrimSuffix(hash, ".dir")
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("refusing to push %s: local file md5 is %s (run `gvc fsck`)", hash, got)
	}
	_ = os.Chmod(tmpName, 0o444)
	if err := os.Rename(tmpName, dst); err != nil {
		// Another worker may have committed the same immutable object.
		if _, stErr := os.Stat(dst); stErr == nil {
			return nil
		}
		return err
	}
	return nil
}

// List returns the object keys (relative to the remote root) present on the
// remote, sorted, matching the S3 key shape.
func (l *Local) List(context.Context) ([]string, error) {
	var keys []string
	base := filepath.Join(l.root, "files", "md5")
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(l.root, p)
		if err != nil {
			return err
		}
		keys = append(keys, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sort.Strings(keys)
	return keys, nil
}

// WalkObjects visits every CAS object in the local remote (canonical files/md5
// and legacy flat layouts), deduplicating hashes that appear in both.
func (l *Local) WalkObjects(ctx context.Context, fn func(Object) error) error {
	seen := make(map[string]bool)
	walkLayout := func(layoutRoot string) error {
		entries, err := os.ReadDir(layoutRoot)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		for _, de := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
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
				if err := ctx.Err(); err != nil {
					return err
				}
				if fe.IsDir() {
					continue
				}
				name := fe.Name()
				base := strings.TrimSuffix(name, ".dir")
				if len(base) != 30 || !isHexString(base) {
					continue
				}
				hash := prefix + name
				if seen[hash] {
					continue
				}
				info, err := fe.Info()
				if err != nil {
					continue
				}
				seen[hash] = true
				if err := fn(Object{Hash: hash, Size: info.Size()}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walkLayout(filepath.Join(l.root, "files", "md5")); err != nil {
		return err
	}
	return walkLayout(l.root)
}

// Delete removes hash from both canonical and legacy locations if present.
func (l *Local) Delete(_ context.Context, hash string) error {
	for _, legacy := range []bool{false, true} {
		p, err := l.objectPath(hash, legacy)
		if err != nil {
			return err
		}
		if err := os.Remove(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			_ = os.Chmod(p, 0o644)
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
