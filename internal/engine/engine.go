package engine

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
	"sync"
	"sync/atomic"

	"github.com/detailyang/gvc/internal/cache"
	"github.com/detailyang/gvc/internal/gvc"
	"github.com/detailyang/gvc/internal/remote"
)

// Engine coordinates local CAS cache, .gvc pointer files, and remote transfers.
type Engine struct {
	RepoRoot string
	Cache    *cache.Store
	Remote   remote.Backend
	Jobs     int
	Out      io.Writer
	Warn     io.Writer // optional; GC writes lost-manifest warnings here before deleting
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

// Add hashes a file or directory into the local CAS cache, writes the
// <target>.gvc pointer file, and updates the adjacent .gitignore.
func (e *Engine) Add(targetPath string) (string, gvc.Out, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return "", gvc.Out{}, err
	}
	abs = canonicalPath(abs)
	if e.RepoRoot != "" {
		root := canonicalPath(e.RepoRoot)
		rel, relErr := filepath.Rel(root, abs)
		if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if relErr == nil && rel == "." {
				return "", gvc.Out{}, fmt.Errorf("refusing to add repository root %s: add a file or subdirectory inside the repo", root)
			}
			return "", gvc.Out{}, fmt.Errorf("%s is outside the repository root %s", abs, root)
		}
		switch strings.SplitN(filepath.ToSlash(rel), "/", 2)[0] {
		case ".git", ".gvc":
			return "", gvc.Out{}, fmt.Errorf("refusing to add %s: it is inside %s metadata", abs, filepath.ToSlash(rel))
		}
		abs = filepath.Join(root, rel)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", gvc.Out{}, err
	}

	cacheRoot := ""
	if e.Cache != nil && e.Cache.Root != "" {
		if cr, err := filepath.Abs(e.Cache.Root); err == nil {
			cacheRoot = filepath.Clean(cr)
		}
	}

	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	ptrPath := abs + ".gvc"

	var out gvc.Out
	if !st.IsDir() {
		hash, size, err := e.Cache.PutFile(abs)
		if err != nil {
			return "", gvc.Out{}, err
		}
		out = gvc.Out{
			MD5:  hash,
			Size: size,
			Hash: "md5",
			Path: base,
		}
	} else {
		var entries []gvc.DirEntry
		var totalSize int64
		err := filepath.WalkDir(abs, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				// Never swallow VCS metadata, .gvc state, or the CAS cache
				// itself (which would make the directory hash depend on hashing).
				switch d.Name() {
				case ".git", ".gvc", ".hg", ".svn":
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
			entries = append(entries, gvc.DirEntry{
				MD5:     hash,
				RelPath: filepath.ToSlash(rel),
			})
			totalSize += size
			return nil
		})
		if err != nil {
			return "", gvc.Out{}, err
		}
		raw, dirHash, err := gvc.EncodeDirManifest(entries)
		if err != nil {
			return "", gvc.Out{}, err
		}
		if _, err := e.Cache.PutBytes(raw, dirHash); err != nil {
			return "", gvc.Out{}, err
		}
		out = gvc.Out{
			MD5:    dirHash,
			Size:   totalSize,
			NFiles: len(entries),
			Hash:   "md5",
			Path:   base,
		}
	}

	if err := gvc.WritePointer(ptrPath, gvc.PointerFile{Outs: []gvc.Out{out}}); err != nil {
		return "", gvc.Out{}, err
	}
	if err := gvc.EnsureGitignore(dir, base); err != nil {
		return "", gvc.Out{}, err
	}
	return ptrPath, out, nil
}

// RemoveResult reports what Remove deleted.
type RemoveResult struct {
	PointersRemoved int
	OutsRemoved     int
}

// Remove untracks the given .gvc pointer files, cleans up their adjacent
// .gitignore entries, and optionally deletes the materialized workspace outputs
// when removeOuts is true. Cached and remote objects are never touched.
func (e *Engine) Remove(pointerPaths []string, removeOuts bool) (RemoveResult, error) {
	var res RemoveResult
	for _, pp := range pointerPaths {
		pf, err := gvc.ReadPointer(pp)
		if err != nil {
			return res, err
		}
		ptrDir := filepath.Dir(pp)
		for _, out := range pf.Outs {
			outPath, err := safeSubpath(ptrDir, out.Path)
			if err != nil {
				return res, fmt.Errorf("%s: %w", pp, err)
			}
			if err := gvc.RemoveGitignore(ptrDir, out.Path); err != nil {
				return res, fmt.Errorf("%s: update .gitignore: %w", pp, err)
			}
			if removeOuts {
				if _, err := os.Lstat(outPath); err == nil {
					if err := os.RemoveAll(outPath); err != nil {
						return res, fmt.Errorf("%s: remove output %s: %w", pp, outPath, err)
					}
					res.OutsRemoved++
				} else if !errors.Is(err, os.ErrNotExist) {
					return res, err
				}
			}
		}
		if err := os.Remove(pp); err != nil {
			return res, fmt.Errorf("remove pointer %s: %w", pp, err)
		}
		res.PointersRemoved++
	}
	return res, nil
}

// ResolveTargets resolves CLI target arguments into concrete .gvc pointer file paths.
// If targets is empty, discovers all .gvc files in RepoRoot.
func (e *Engine) ResolveTargets(targets []string) ([]string, error) {
	if len(targets) == 0 {
		return gvc.DiscoverPointers(e.RepoRoot)
	}
	var out []string
	seen := make(map[string]bool)
	for _, t := range targets {
		p := t
		if !filepath.IsAbs(p) {
			p = filepath.Join(e.RepoRoot, p)
		}
		if !strings.HasSuffix(p, ".gvc") {
			if st, err := os.Stat(p + ".gvc"); err == nil && !st.IsDir() {
				p = p + ".gvc"
			} else if st, err := os.Stat(p); err == nil && st.IsDir() {
				found, err := gvc.DiscoverPointers(p)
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

// Push uploads all objects referenced by the given .gvc pointers from local cache to remote.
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
		pf, err := gvc.ReadPointer(pp)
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
		entries, err := gvc.ParseDirManifest(data)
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
		pf, err := gvc.ReadPointer(pp)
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
			entries, err := gvc.ParseDirManifest(data)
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

// StatusItem describes the sync state of one .gvc pointer output.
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
		pf, err := gvc.ReadPointer(pp)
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
// the selected .gvc pointers.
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

// GCOptions controls which references are preserved and whether remote objects
// are garbage-collected in addition to the local cache.
type GCOptions struct {
	DryRun        bool
	Cloud         bool
	Workspace     bool
	AllBranches   bool
	AllTags       bool
	AllCommits    bool
	ExplicitScope bool // true when targets were explicitly narrowed by caller
}

// MissingManifest is a preserved directory pointer whose .dir manifest could
// not be read, so GC could not enumerate that directory's member objects.
type MissingManifest struct {
	Hash   string
	Source string
}

// GCResult reports what garbage collection removed (or would remove).
type GCResult struct {
	Removed          int
	FreedBytes       int64
	Keep             int
	RemovedList      []string
	CloudRemoved     int
	CloudFreedBytes  int64
	CloudKeep        int
	CloudRemovedList []string
	// MissingManifests lists preserved directory pointers whose manifests were
	// absent from the local cache and, for --cloud runs, confirmed absent on
	// the remote. Member objects of those directories are not in the keep set.
	MissingManifests []MissingManifest
}

// GC removes local cache objects not referenced by the selected .gvc pointers
// (both canonical and legacy cache layouts). With dryRun=true it only reports.
// It refuses to run if a directory manifest needed to enumerate referenced
// objects is missing from the cache.
func (e *Engine) GC(ctx context.Context, pointerPaths []string, dryRun bool) (GCResult, error) {
	return e.GCWithOptions(ctx, pointerPaths, GCOptions{
		DryRun:        dryRun,
		Workspace:     true,
		ExplicitScope: true,
	})
}

// GCWithOptions garbage-collects unreferenced objects from the local cache and,
// when opts.Cloud is true, from the configured remote backend.
//
// Directory manifests missing from the local cache are fetched from the remote
// during --cloud runs. If a preserved manifest is absent both locally and on
// the remote, cloud GC keeps the manifest hash, skips enumerating its members,
// records every such pointer in GCResult.MissingManifests, and continues.
// Local-only GC still refuses, listing every missing manifest, because it does
// not consult the remote and cannot tell a recoverable cache miss from a lost
// manifest.
func (e *Engine) GCWithOptions(ctx context.Context, pointerPaths []string, opts GCOptions) (GCResult, error) {
	var res GCResult
	if opts.Cloud && e.Remote == nil {
		return res, fmt.Errorf("no remote configured for cloud gc")
	}

	var sources []gitPointer
	if opts.Workspace {
		allPtrs := append([]string(nil), pointerPaths...)
		// When sharing a cache outside RepoRoot across Git worktrees and no
		// explicit target subset was requested, also preserve sibling worktrees.
		if !opts.ExplicitScope && e.RepoRoot != "" && e.isSharedCacheOutsideRepo() {
			seenPtr := make(map[string]bool, len(allPtrs))
			for _, p := range allPtrs {
				seenPtr[filepath.Clean(p)] = true
			}
			repoClean := canonicalPath(e.RepoRoot)
			for _, wt := range gitWorktreeRoots(ctx, e.RepoRoot) {
				if canonicalPath(wt) == repoClean {
					continue
				}
				wtPtrs, err := gvc.DiscoverPointers(wt)
				if err != nil {
					continue
				}
				for _, p := range wtPtrs {
					cp := filepath.Clean(p)
					if !seenPtr[cp] {
						seenPtr[cp] = true
						allPtrs = append(allPtrs, cp)
					}
				}
			}
		}
		for _, pp := range allPtrs {
			pf, err := gvc.ReadPointer(pp)
			if err != nil {
				return res, err
			}
			sources = append(sources, gitPointer{Source: pp, Pointer: pf})
		}
	}

	if opts.AllBranches || opts.AllTags || opts.AllCommits {
		if e.RepoRoot == "" {
			return res, fmt.Errorf("cannot scan git history without a repository root")
		}
		gitPtrs, err := collectGitPointers(ctx, e.RepoRoot, opts)
		if err != nil {
			return res, err
		}
		sources = append(sources, gitPtrs...)
	}

	keepSet := make(map[string]bool)
	manifestMembers := make(map[string][]string)
	lostManifests := make(map[string]bool)
	seenMissing := make(map[string]bool)
	var missing []MissingManifest

	recordMissing := func(hash, source string) {
		// Keep the manifest hash itself so a surviving .dir object is never
		// treated as unreferenced. Members cannot be enumerated.
		keepSet[hash] = true
		lostManifests[hash] = true
		key := source + "\x00" + hash
		if seenMissing[key] {
			return
		}
		seenMissing[key] = true
		missing = append(missing, MissingManifest{Hash: hash, Source: source})
	}

	for _, src := range sources {
		for _, out := range src.Pointer.Outs {
			if !out.CacheEnabled() || out.MD5 == "" {
				continue
			}
			if !out.IsDir() {
				keepSet[out.MD5] = true
				continue
			}
			if lostManifests[out.MD5] {
				recordMissing(out.MD5, src.Source)
				continue
			}
			if members, cached := manifestMembers[out.MD5]; cached {
				keepSet[out.MD5] = true
				for _, h := range members {
					keepSet[h] = true
				}
				continue
			}
			hashes, ok, err := e.outputHashes(out)
			if err != nil {
				return res, fmt.Errorf("%s: %w", src.Source, err)
			}
			if !ok && opts.Cloud && e.Remote != nil {
				// For pointers whose .dir manifest is not in local cache,
				// read the manifest from the remote to preserve members.
				hashes, ok, err = e.remoteDirManifestHashes(ctx, out.MD5)
				if err != nil {
					return res, fmt.Errorf("cannot gc: read remote dir manifest %s for %s: %w", out.MD5, src.Source, err)
				}
			}
			if !ok {
				recordMissing(out.MD5, src.Source)
				continue
			}
			manifestMembers[out.MD5] = hashes
			keepSet[out.MD5] = true
			for _, h := range hashes {
				keepSet[h] = true
			}
		}
	}

	if len(missing) > 0 {
		sort.Slice(missing, func(i, j int) bool {
			if missing[i].Source != missing[j].Source {
				return missing[i].Source < missing[j].Source
			}
			return missing[i].Hash < missing[j].Hash
		})
		res.MissingManifests = missing
		if !opts.Cloud {
			// Local-only GC does not consult the remote, so a missing cache
			// manifest may still be recoverable. Refuse rather than delete
			// members that a later fetch could still prove are referenced.
			return res, missingManifestsError(missing)
		}
		// Cloud GC confirmed each missing manifest is also absent on the
		// remote. Warn before any deletion so a later listing/delete failure
		// still tells the operator which directories were excluded from retention.
		e.warnMissingManifests(missing)
	}

	// 1. Local cache GC.
	err := e.Cache.Walk(func(obj cache.Object) error {
		if keepSet[obj.Hash] {
			res.Keep++
			return nil
		}
		if opts.DryRun {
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

	// 2. Optional remote/cloud GC.
	if opts.Cloud {
		var toRemove []remote.Object
		err := e.Remote.WalkObjects(ctx, func(obj remote.Object) error {
			if keepSet[obj.Hash] {
				res.CloudKeep++
				return nil
			}
			toRemove = append(toRemove, obj)
			return nil
		})
		if err != nil {
			return res, fmt.Errorf("walk remote objects: %w", err)
		}
		sort.Slice(toRemove, func(i, j int) bool {
			return toRemove[i].Hash < toRemove[j].Hash
		})
		if opts.DryRun {
			for _, obj := range toRemove {
				res.CloudRemoved++
				res.CloudFreedBytes += obj.Size
				res.CloudRemovedList = append(res.CloudRemovedList, obj.Hash)
			}
		} else if len(toRemove) > 0 {
			sizeByHash := make(map[string]int64, len(toRemove))
			hashes := make([]string, len(toRemove))
			for i, obj := range toRemove {
				hashes[i] = obj.Hash
				sizeByHash[obj.Hash] = obj.Size
			}
			var mu sync.Mutex
			err := runPool(ctx, e.jobs(), hashes, func(ctx context.Context, h string) error {
				if err := e.Remote.Delete(ctx, h); err != nil {
					return fmt.Errorf("delete remote %s: %w", h, err)
				}
				mu.Lock()
				res.CloudRemoved++
				res.CloudFreedBytes += sizeByHash[h]
				res.CloudRemovedList = append(res.CloudRemovedList, h)
				mu.Unlock()
				return nil
			})
			if err != nil {
				sort.Strings(res.CloudRemovedList)
				return res, err
			}
			sort.Strings(res.CloudRemovedList)
		}
	}

	return res, nil
}

func (e *Engine) warnMissingManifests(missing []MissingManifest) {
	if e.Warn == nil || len(missing) == 0 {
		return
	}
	for _, m := range missing {
		fmt.Fprintf(e.Warn, "gvc: warning: dir manifest %s for %s is missing from local cache and remote; member objects of this directory cannot be preserved and may be deleted as unreferenced\n", m.Hash, m.Source)
	}
	fmt.Fprintf(e.Warn, "gvc: warning: %d preserved directory manifest(s) unreadable; review the deletion list before removing objects\n", len(missing))
}

func missingManifestsError(missing []MissingManifest) error {
	var b strings.Builder
	fmt.Fprintf(&b, "cannot gc: %d dir manifest(s) missing from local cache (run `gvc pull` or `gvc fetch` first)", len(missing))
	for _, m := range missing {
		fmt.Fprintf(&b, "\n  %s for %s", m.Hash, m.Source)
	}
	b.WriteString("\nlocal-only gc does not consult the remote; if a manifest is also absent there, preview with `gvc gc --cloud --dry` and an explicit scope such as --workspace")
	return errors.New(b.String())
}

func (e *Engine) isSharedCacheOutsideRepo() bool {
	if e.Cache == nil || e.Cache.Root == "" || e.RepoRoot == "" {
		return false
	}
	root := canonicalPath(e.RepoRoot)
	cacheRoot := canonicalPath(e.Cache.Root)
	rel, err := filepath.Rel(root, cacheRoot)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (e *Engine) remoteDirManifestHashes(ctx context.Context, dirHash string) ([]string, bool, error) {
	ok, err := e.Remote.Exists(ctx, dirHash)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	rc, err := e.Remote.Get(ctx, dirHash)
	if err != nil {
		return nil, false, err
	}
	data, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		return nil, false, readErr
	}
	sum := md5.Sum(data)
	want := strings.TrimSuffix(dirHash, ".dir")
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, false, fmt.Errorf("remote manifest %s is corrupt (md5 %s)", dirHash, got)
	}
	entries, err := gvc.ParseDirManifest(data)
	if err != nil {
		return nil, false, fmt.Errorf("parse dir manifest %s: %w", dirHash, err)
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
	if !seen[dirHash] {
		hashes = append(hashes, dirHash)
	}
	return hashes, true, nil
}

// outputHashes returns every object hash an output depends on: the object
// itself for files, or member objects plus the manifest for directories.
// The second return value is false when a directory's manifest is not in the
// local cache (in which case only the manifest hash is returned).
func (e *Engine) outputHashes(out gvc.Out) ([]string, bool, error) {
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
	entries, err := gvc.ParseDirManifest(data)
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
		pf, err := gvc.ReadPointer(pp)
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
		pf, err := gvc.ReadPointer(pp)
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
