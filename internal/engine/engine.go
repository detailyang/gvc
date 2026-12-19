package engine

import (
	"context"
	"errors"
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
	abs = canonicalPath(abs)
	if e.RepoRoot != "" {
		root := canonicalPath(e.RepoRoot)
		rel, relErr := filepath.Rel(root, abs)
		if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if relErr == nil && rel == "." {
				return "", dvc.Out{}, fmt.Errorf("refusing to add repository root %s: add a file or subdirectory inside the repo", root)
			}
			return "", dvc.Out{}, fmt.Errorf("%s is outside the repository root %s", abs, root)
		}
		switch strings.SplitN(filepath.ToSlash(rel), "/", 2)[0] {
		case ".git", ".dvc", ".gvc":
			return "", dvc.Out{}, fmt.Errorf("refusing to add %s: it is inside %s metadata", abs, filepath.ToSlash(rel))
		}
		abs = filepath.Join(root, rel)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", dvc.Out{}, err
	}

	cacheRoot := ""
	if e.Cache != nil && e.Cache.Root != "" {
		if cr, err := filepath.Abs(e.Cache.Root); err == nil {
			cacheRoot = filepath.Clean(cr)
		}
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
				// Never swallow VCS metadata, .dvc/.gvc state, or the CAS cache
				// itself (which would make the directory hash depend on hashing).
				switch d.Name() {
				case ".git", ".dvc", ".gvc", ".hg", ".svn":
					return filepath.SkipDir
				}
				if cacheRoot != "" && filepath.Clean(p) == cacheRoot {
					return filepath.SkipDir
				}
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
// Every object's MD5 is verified before upload, and directory manifests are
// uploaded only after all leaf objects they reference.
func (e *Engine) Push(ctx context.Context, pointerPaths []string) (pushed int, skipped int, err error) {
	if e.Remote == nil {
		return 0, 0, fmt.Errorf("no remote configured")
	}
	leaves, manifests, err := e.collectLocalHashes(pointerPaths)
	if err != nil {
		return 0, 0, err
	}

	var pushedCount, skippedCount atomic.Int64
	uploadOne := func(ctx context.Context, hash string) error {
		src, ok, err := e.Cache.Lookup(hash)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("object %s missing from local cache (run `gvc add` or `gvc pull` first)", hash)
		}
		if err := e.Cache.Verify(hash); err != nil {
			return err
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
	}
	phase := func(hashes []string) error {
		return runPool(ctx, e.jobs(), hashes, uploadOne)
	}

	// Objects first, manifests last: a manifest must never become visible on
	// the remote before the objects it references.
	if err := phase(leaves); err != nil {
		return int(pushedCount.Load()), int(skippedCount.Load()), err
	}
	if err := phase(manifests); err != nil {
		return int(pushedCount.Load()), int(skippedCount.Load()), err
	}
	return int(pushedCount.Load()), int(skippedCount.Load()), nil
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
		if err := e.Cache.Verify(dh); err != nil {
			return int(fetchedCount.Load()), int(skippedCount.Load()), err
		}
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
			target, err := safeSubpath(baseDir, out.Path)
			if err != nil {
				return checkedOut, fmt.Errorf("%s: %w", pp, err)
			}
			if !out.IsDir() {
				if err := e.Cache.CheckoutFile(out.MD5, target); err != nil {
					return checkedOut, err
				}
				checkedOut++
				continue
			}
			if err := e.Cache.Verify(out.MD5); err != nil {
				return checkedOut, err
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
				dst, err := safeSubpath(target, entry.RelPath)
				if err != nil {
					return checkedOut, fmt.Errorf("%s: %w", pp, err)
				}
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
// If checkout fails because a cached object is corrupt, the corrupt object(s)
// are dropped and re-fetched from the remote once before retrying checkout.
func (e *Engine) Pull(ctx context.Context, pointerPaths []string) (fetched, checkedOut int, err error) {
	fetched, _, err = e.Fetch(ctx, pointerPaths)
	if err != nil {
		return fetched, 0, err
	}
	checkedOut, err = e.Checkout(pointerPaths)
	if err == nil {
		return fetched, checkedOut, nil
	}
	firstErr := err
	if healErr := e.dropCorrupt(pointerPaths); healErr != nil {
		return fetched, checkedOut, firstErr
	}
	more, _, fetchErr := e.Fetch(ctx, pointerPaths)
	if fetchErr != nil {
		return fetched + more, checkedOut, fetchErr
	}
	checkedOut, err = e.Checkout(pointerPaths)
	return fetched + more, checkedOut, err
}

// dropCorrupt removes locally corrupt objects referenced by pointerPaths so a
// subsequent Fetch re-downloads them. Returns an error when nothing was corrupt
// (so callers can surface the original failure).
func (e *Engine) dropCorrupt(pointerPaths []string) error {
	refs, err := e.referencedHashes(pointerPaths)
	if err != nil {
		return err
	}
	healed := false
	for _, h := range refs {
		err := e.Cache.Verify(h)
		if err == nil || !errors.Is(err, cache.ErrObjectCorrupt) {
			continue
		}
		if _, removed, rerr := e.Cache.Remove(h); rerr != nil {
			return rerr
		} else if removed {
			healed = true
		}
	}
	if !healed {
		return errors.New("no corrupt cache objects found")
	}
	return nil
}

// StatusItem describes the sync state of one .dvc pointer output.
type StatusItem struct {
	Pointer       string
	Path          string
	Hash          string
	InCache       bool
	InRemote      bool
	MissingObjs   int
	MissingRemote int
}

// Status inspects local cache and (when cloud=true) remote presence for pointerPaths.
// Directory outputs are expanded through their manifests, so a partial cache or
// partial remote is reported as not-in-cache / not-on-remote with a missing count.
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
			hashes, _, err := e.outputHashes(out)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", pp, err)
			}
			item := StatusItem{
				Pointer: pp,
				Path:    out.Path,
				Hash:    out.MD5,
			}
			for _, h := range hashes {
				if !e.Cache.Has(h) {
					item.MissingObjs++
				}
			}
			item.InCache = item.MissingObjs == 0
			if cloud && e.Remote != nil {
				missing, err := e.missingRemote(ctx, hashes)
				if err != nil {
					return nil, fmt.Errorf("remote status %s: %w", out.MD5, err)
				}
				item.MissingRemote = missing
				item.InRemote = missing == 0
			}
			items = append(items, item)
		}
	}
	return items, nil
}

func (e *Engine) missingRemote(ctx context.Context, hashes []string) (int, error) {
	var mu sync.Mutex
	missing := 0
	err := runPool(ctx, e.jobs(), hashes, func(ctx context.Context, h string) error {
		ok, err := e.Remote.Exists(ctx, h)
		if err != nil {
			return err
		}
		if !ok {
			mu.Lock()
			missing++
			mu.Unlock()
		}
		return nil
	})
	return missing, err
}

// FSCKResult reports the integrity check outcome over all objects referenced by
// the selected .dvc pointers.
type FSCKResult struct {
	Objects       int
	MissingLocal  []string
	Corrupt       []string
	MissingRemote []string
}

// OK reports whether no problem was found.
func (r FSCKResult) OK() bool {
	return len(r.MissingLocal) == 0 && len(r.Corrupt) == 0 && len(r.MissingRemote) == 0
}

// FSCK verifies every referenced object exists in the local cache with the
// content its hash promises (full MD5 recomputation). With cloud=true it also
// checks that each object exists on the remote (presence only, no download).
func (e *Engine) FSCK(ctx context.Context, pointerPaths []string, cloud bool) (FSCKResult, error) {
	res := FSCKResult{}
	refs, err := e.referencedHashes(pointerPaths)
	if err != nil {
		return res, err
	}
	res.Objects = len(refs)

	var mu sync.Mutex
	err = runPool(ctx, e.jobs(), refs, func(ctx context.Context, h string) error {
		if err := e.Cache.Verify(h); err != nil {
			mu.Lock()
			if errors.Is(err, cache.ErrObjectNotFound) {
				res.MissingLocal = append(res.MissingLocal, h)
			} else {
				res.Corrupt = append(res.Corrupt, h)
			}
			mu.Unlock()
		}
		if cloud && e.Remote != nil {
			ok, err := e.Remote.Exists(ctx, h)
			if err != nil {
				return fmt.Errorf("check remote %s: %w", h, err)
			}
			if !ok {
				mu.Lock()
				res.MissingRemote = append(res.MissingRemote, h)
				mu.Unlock()
			}
		}
		return nil
	})
	sort.Strings(res.MissingLocal)
	sort.Strings(res.Corrupt)
	sort.Strings(res.MissingRemote)
	return res, err
}

// GCResult reports what garbage collection removed (or would remove).
type GCResult struct {
	Removed     int
	FreedBytes  int64
	Keep        int
	RemovedList []string
}

// GC removes cache objects not referenced by the selected .dvc pointers
// (both DVC 3.x and legacy 2.x cache layouts). With dryRun=true it only
// reports. It refuses to run if a directory manifest needed to enumerate
// referenced objects is missing from the cache.
func (e *Engine) GC(ctx context.Context, pointerPaths []string, dryRun bool) (GCResult, error) {
	var res GCResult
	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return res, err
		}
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" || !out.IsDir() {
				continue
			}
			if _, ok, err := e.outputHashes(out); err != nil {
				return res, err
			} else if !ok {
				return res, fmt.Errorf("cannot gc: dir manifest %s for %s is missing from local cache (run `gvc pull` or `gvc fetch` first)", out.MD5, pp)
			}
		}
	}
	refs, err := e.referencedHashes(pointerPaths)
	if err != nil {
		return res, err
	}
	keepSet := make(map[string]bool, len(refs))
	for _, h := range refs {
		keepSet[h] = true
	}

	err = e.Cache.Walk(func(obj cache.Object) error {
		if keepSet[obj.Hash] {
			res.Keep++
			return nil
		}
		if dryRun {
			res.Removed++
			res.FreedBytes += obj.Size
			res.RemovedList = append(res.RemovedList, obj.Hash)
			return nil
		}
		freed, removed, err := e.Cache.Remove(obj.Hash)
		if err != nil {
			return err
		}
		if removed {
			res.Removed++
			res.FreedBytes += freed
			res.RemovedList = append(res.RemovedList, obj.Hash)
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	sort.Strings(res.RemovedList)
	return res, nil
}

// outputHashes returns every object hash an output depends on: the object
// itself for files, or member objects plus the manifest for directories.
// The second return value is false when a directory's manifest is not in the
// local cache (in which case only the manifest hash is returned).
func (e *Engine) outputHashes(out dvc.Out) ([]string, bool, error) {
	if !out.IsDir() {
		return []string{out.MD5}, true, nil
	}
	p, ok, err := e.Cache.Lookup(out.MD5)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return []string{out.MD5}, false, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false, err
	}
	entries, err := dvc.ParseDirManifest(data)
	if err != nil {
		return nil, false, fmt.Errorf("parse dir manifest %s: %w", out.MD5, err)
	}
	seen := make(map[string]bool, len(entries)+1)
	hashes := make([]string, 0, len(entries)+1)
	for _, entry := range entries {
		if entry.MD5 == "" || seen[entry.MD5] {
			continue
		}
		seen[entry.MD5] = true
		hashes = append(hashes, entry.MD5)
	}
	if !seen[out.MD5] {
		hashes = append(hashes, out.MD5)
	}
	return hashes, true, nil
}

func (e *Engine) referencedHashes(pointerPaths []string) ([]string, error) {
	seen := make(map[string]bool)
	var hashes []string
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
			hs, _, err := e.outputHashes(out)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", pp, err)
			}
			for _, h := range hs {
				add(h)
			}
		}
	}
	sort.Strings(hashes)
	return hashes, nil
}

// collectLocalHashes splits referenced objects into leaf objects and .dir
// manifests. All of them must be present in the local cache.
func (e *Engine) collectLocalHashes(pointerPaths []string) (leaves, manifests []string, err error) {
	seenLeaf := make(map[string]bool)
	seenManifest := make(map[string]bool)
	addLeaf := func(h string) {
		if h != "" && !seenLeaf[h] {
			seenLeaf[h] = true
			leaves = append(leaves, h)
		}
	}
	addManifest := func(h string) {
		if h != "" && !seenManifest[h] {
			seenManifest[h] = true
			manifests = append(manifests, h)
		}
	}

	for _, pp := range pointerPaths {
		pf, err := dvc.ReadPointer(pp)
		if err != nil {
			return nil, nil, err
		}
		for _, out := range pf.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			if !out.IsDir() {
				addLeaf(out.MD5)
				continue
			}
			hashes, ok, err := e.outputHashes(out)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				return nil, nil, fmt.Errorf("dir manifest %s for %s missing from local cache", out.MD5, pp)
			}
			for _, h := range hashes {
				if h == out.MD5 {
					addManifest(h)
				} else {
					addLeaf(h)
				}
			}
		}
	}
	return leaves, manifests, nil
}

// safeSubpath joins rel under base and rejects absolute paths or paths that
// escape base via "..". Pointer files and .dir manifests are untrusted input
// from cloned repositories, so checkout must never write outside the workspace.
func safeSubpath(base, rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", errors.New("empty path in pointer/manifest")
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || filepath.IsAbs(filepath.FromSlash(rel)) {
		return "", fmt.Errorf("refusing absolute path %q", rel)
	}
	joined := filepath.Join(base, filepath.FromSlash(rel))
	r, err := filepath.Rel(base, joined)
	if err != nil {
		return "", err
	}
	if r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", fmt.Errorf("refusing path %q: escapes %s", rel, base)
	}
	return joined, nil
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

func canonicalPath(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		return filepath.Join(filepath.Clean(dir), filepath.Base(clean))
	}
	return clean
}
