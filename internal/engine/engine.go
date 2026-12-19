package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/detailyang/gvc/internal/cache"
	"github.com/detailyang/gvc/internal/dvc"
	"github.com/detailyang/gvc/internal/remote"
)

// Engine coordinates local CAS cache, .dvc pointer files, and remote transfers.
type Engine struct {
	RepoRoot string
	Cache    *cache.Store
	Remote   remote.Backend
	Jobs     int
	Out      io.Writer
}

func (e *Engine) jobs() int {
	if e.Jobs <= 0 {
		return 4
	}
	return e.Jobs
}

func (e *Engine) logf(format string, args ...any) {
	if e.Out != nil {
		fmt.Fprintf(e.Out, format+"\n", args...)
	}
}

// Add hashes a file or directory into the local CAS cache, writes the DVC-compatible
// <target>.dvc pointer file, and updates the adjacent .gitignore.
func (e *Engine) Add(targetPath string) (string, dvc.Out, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return "", dvc.Out{}, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", dvc.Out{}, err
	}

	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	ptrPath := abs + ".dvc"

	var out dvc.Out
	if !st.IsDir() {
		hash, size, err := e.Cache.PutFile(abs)
		if err != nil {
			return "", dvc.Out{}, err
		}
		out = dvc.Out{
			MD5:  hash,
			Size: size,
			Hash: "md5",
			Path: base,
		}
	} else {
		var entries []dvc.DirEntry
		var totalSize int64
		err := filepath.WalkDir(abs, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(abs, p)
			if err != nil {
				return err
			}
			hash, size, err := e.Cache.PutFile(p)
			if err != nil {
				return err
			}
			entries = append(entries, dvc.DirEntry{
				MD5:     hash,
				RelPath: filepath.ToSlash(rel),
			})
			totalSize += size
			return nil
		})
		if err != nil {
			return "", dvc.Out{}, err
		}
		raw, dirHash, err := dvc.EncodeDirManifest(entries)
		if err != nil {
			return "", dvc.Out{}, err
		}
		if _, err := e.Cache.PutBytes(raw, dirHash); err != nil {
			return "", dvc.Out{}, err
		}
		out = dvc.Out{
			MD5:    dirHash,
			Size:   totalSize,
			NFiles: len(entries),
			Hash:   "md5",
			Path:   base,
		}
	}

	if err := dvc.WritePointer(ptrPath, dvc.PointerFile{Outs: []dvc.Out{out}}); err != nil {
		return "", dvc.Out{}, err
	}
	if err := dvc.EnsureGitignore(dir, base); err != nil {
		return "", dvc.Out{}, err
	}
	return ptrPath, out, nil
}

// ResolveTargets resolves CLI target arguments into concrete .dvc pointer file paths.
// If targets is empty, discovers all .dvc files in RepoRoot.
func (e *Engine) ResolveTargets(targets []string) ([]string, error) {
	if len(targets) == 0 {
		return dvc.DiscoverPointers(e.RepoRoot)
	}
	var out []string
	seen := make(map[string]bool)
	for _, t := range targets {
		p := t
		if !filepath.IsAbs(p) {
			p = filepath.Join(e.RepoRoot, p)
		}
		if !strings.HasSuffix(p, ".dvc") {
			if st, err := os.Stat(p + ".dvc"); err == nil && !st.IsDir() {
				p = p + ".dvc"
			} else if st, err := os.Stat(p); err == nil && st.IsDir() {
				found, err := dvc.DiscoverPointers(p)
				if err != nil {
					return nil, err
				}
				for _, f := range found {
					if !seen[f] {
						seen[f] = true
						out = append(out, f)
					}
				}
				continue
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Push uploads all objects referenced by the given .dvc pointers from local cache to remote.
func (e *Engine) Push(ctx context.Context, pointerPaths []string) (pushed int, skipped int, err error) {
	if e.Remote == nil {
		return 0, 0, fmt.Errorf("no remote configured")
	}
	hashes, err := e.collectLocalHashes(pointerPaths)
	if err != nil {
		return 0, 0, err
	}
	if len(hashes) == 0 {
		return 0, 0, nil
	}

	var pushedCount, skippedCount atomic.Int64
	err = runPool(ctx, e.jobs(), hashes, func(ctx context.Context, hash string) error {
		src, ok, err := e.Cache.Lookup(hash)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("object %s missing from local cache (run `gvc add` or `gvc pull` first)", hash)
		}
		exists, err := e.Remote.Exists(ctx, hash)
		if err != nil {
			return fmt.Errorf("check remote %s: %w", hash, err)
		}
		if exists {
			skippedCount.Add(1)
			return nil
		}
		if err := e.Remote.Put(ctx, hash, src); err != nil {
			return fmt.Errorf("push %s: %w", hash, err)
		}
		pushedCount.Add(1)
		return nil
	})
	return int(pushedCount.Load()), int(skippedCount.Load()), err
}

// Fetch downloads all objects referenced by pointerPaths into local cache (without checkout).
func (e *Engine) Fetch(ctx context.Context, pointerPaths []string) (fetched int, skipped int, err error) {
	if e.Remote == nil {
		return 0, 0, fmt.Errorf("no remote configured")
	}

	// Phase 1: ensure all top-level hashes (including .dir manifests) are in local cache.
	topHashes := make([]string, 0, len(pointerPaths))
	dirHashes := make([]string, 0)
	seen := make(map[string]bool)

	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return 0, 0, err
		}
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			if !seen[out.MD5] {
				seen[out.MD5] = true
				topHashes = append(topHashes, out.MD5)
			}
			if out.IsDir() {
				dirHashes = append(dirHashes, out.MD5)
			}
		}
	}

	var fetchedCount, skippedCount atomic.Int64
	downloadOne := func(ctx context.Context, hash string) error {
		if e.Cache.Has(hash) {
			skippedCount.Add(1)
			return nil
		}
		rc, err := e.Remote.Get(ctx, hash)
		if err != nil {
			return fmt.Errorf("fetch %s: %w", hash, err)
		}
		defer rc.Close()
		if _, _, err := e.Cache.PutReader(rc, hash); err != nil {
			return fmt.Errorf("cache %s: %w", hash, err)
		}
		fetchedCount.Add(1)
		return nil
	}

	if err := runPool(ctx, e.jobs(), topHashes, downloadOne); err != nil {
		return int(fetchedCount.Load()), int(skippedCount.Load()), err
	}

	// Phase 2: expand .dir manifests and fetch all member file hashes.
	var memberHashes []string
	for _, dh := range dirHashes {
		p, ok, err := e.Cache.Lookup(dh)
		if err != nil || !ok {
			return int(fetchedCount.Load()), int(skippedCount.Load()), fmt.Errorf("dir manifest %s missing from cache", dh)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return int(fetchedCount.Load()), int(skippedCount.Load()), err
		}
		entries, err := dvc.ParseDirManifest(data)
		if err != nil {
			return int(fetchedCount.Load()), int(skippedCount.Load()), err
		}
		for _, entry := range entries {
			if !seen[entry.MD5] {
				seen[entry.MD5] = true
				memberHashes = append(memberHashes, entry.MD5)
			}
		}
	}

	if err := runPool(ctx, e.jobs(), memberHashes, downloadOne); err != nil {
		return int(fetchedCount.Load()), int(skippedCount.Load()), err
	}
	return int(fetchedCount.Load()), int(skippedCount.Load()), nil
}

// Checkout materializes files/directories from local cache into the workspace.
func (e *Engine) Checkout(pointerPaths []string) (int, error) {
	checkedOut := 0
	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return checkedOut, err
		}
		baseDir := filepath.Dir(pp)
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			target := filepath.Join(baseDir, filepath.FromSlash(out.Path))
			if !out.IsDir() {
				if err := e.Cache.CheckoutFile(out.MD5, target); err != nil {
					return checkedOut, err
				}
				checkedOut++
				continue
			}
			manifestPath, ok, err := e.Cache.Lookup(out.MD5)
			if err != nil || !ok {
				return checkedOut, fmt.Errorf("dir manifest %s not in cache (run `gvc pull`)", out.MD5)
			}
			data, err := os.ReadFile(manifestPath)
			if err != nil {
				return checkedOut, err
			}
			entries, err := dvc.ParseDirManifest(data)
			if err != nil {
				return checkedOut, err
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return checkedOut, err
			}
			for _, entry := range entries {
				dst := filepath.Join(target, filepath.FromSlash(entry.RelPath))
				if err := e.Cache.CheckoutFile(entry.MD5, dst); err != nil {
					return checkedOut, err
				}
				checkedOut++
			}
		}
	}
	return checkedOut, nil
}

// Pull fetches objects from remote into local cache and checks them out to the workspace.
func (e *Engine) Pull(ctx context.Context, pointerPaths []string) (fetched, checkedOut int, err error) {
	fetched, _, err = e.Fetch(ctx, pointerPaths)
	if err != nil {
		return fetched, 0, err
	}
	checkedOut, err = e.Checkout(pointerPaths)
	return fetched, checkedOut, err
}

// StatusItem describes the sync state of one .dvc pointer output.
type StatusItem struct {
	Pointer     string
	Path        string
	Hash        string
	InCache     bool
	InRemote    bool
	MissingObjs int
}

// Status inspects local cache and (when cloud=true) remote presence for pointerPaths.
func (e *Engine) Status(ctx context.Context, pointerPaths []string, cloud bool) ([]StatusItem, error) {
	var items []StatusItem
	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return nil, err
		}
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			item := StatusItem{
				Pointer: pp,
				Path:    out.Path,
				Hash:    out.MD5,
				InCache: e.Cache.Has(out.MD5),
			}
			if cloud && e.Remote != nil {
				ok, err := e.Remote.Exists(ctx, out.MD5)
				if err != nil {
					return nil, fmt.Errorf("remote status %s: %w", out.MD5, err)
				}
				item.InRemote = ok
			}
			items = append(items, item)
		}
	}
	return items, nil
}

func (e *Engine) collectLocalHashes(pointerPaths []string) ([]string, error) {
	var hashes []string
	seen := make(map[string]bool)
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			hashes = append(hashes, h)
		}
	}

	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return nil, err
		}
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			if out.IsDir() {
				p, ok, err := e.Cache.Lookup(out.MD5)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, fmt.Errorf("dir manifest %s for %s missing from local cache", out.MD5, pp)
				}
				data, err := os.ReadFile(p)
				if err != nil {
					return nil, err
				}
				entries, err := dvc.ParseDirManifest(data)
				if err != nil {
					return nil, err
				}
				// Push member blobs first, then the .dir manifest (same safety invariant as DVC).
				for _, entry := range entries {
					add(entry.MD5)
				}
			}
			add(out.MD5)
		}
	}
	return hashes, nil
}

func runPool(ctx context.Context, workers int, items []string, fn func(context.Context, string) error) error {
	if len(items) == 0 {
		return nil
	}
	if workers > len(items) {
		workers = len(items)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan string, len(items))
	for _, it := range items {
		ch <- it
	}
	close(ch)

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range ch {
				if ctx.Err() != nil {
					return
				}
				if err := fn(ctx, item); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}
