package engine

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/detailyang/gvc/internal/cache"
	"github.com/detailyang/gvc/internal/dvc"
)

type memRemote struct {
	mu   sync.Mutex
	objs map[string][]byte
}

func (m *memRemote) Scheme() string     { return "mem" }
func (m *memRemote) URL() string        { return "mem://test" }
func (m *memRemote) AuthSource() string { return "test" }
func (m *memRemote) Check(context.Context) error {
	return nil
}
func (m *memRemote) Exists(_ context.Context, hash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objs[hash]
	return ok, nil
}
func (m *memRemote) Get(_ context.Context, hash string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objs[hash]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
func (m *memRemote) Put(_ context.Context, hash string, srcPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objs[hash] = data
	return nil
}
func (m *memRemote) List(context.Context) ([]string, error) { return nil, nil }

func TestAddPushWipePullRoundTrip(t *testing.T) {
	repo := t.TempDir()
	assetDir := filepath.Join(repo, "assets", "release")
	if err := os.MkdirAll(filepath.Join(assetDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "cut.mp4"), []byte("video-bytes-1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "sub", "audio.wav"), []byte("audio-bytes-2"), 0o644); err != nil {
		t.Fatal(err)
	}

	rem := &memRemote{objs: make(map[string][]byte)}
	eng := &Engine{
		RepoRoot: repo,
		Cache:    cache.Open(repo, ""),
		Remote:   rem,
		Jobs:     2,
	}

	ptrPath, out, err := eng.Add(assetDir)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !out.IsDir() || out.NFiles != 2 {
		t.Fatalf("unexpected out: %+v", out)
	}

	ctx := context.Background()
	pushed, skipped, err := eng.Push(ctx, []string{ptrPath})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if pushed != 3 || skipped != 0 {
		t.Fatalf("expected 3 pushed (2 files + 1 .dir), got pushed=%d skipped=%d", pushed, skipped)
	}

	// Simulate a brand-new machine: wipe both workspace directory and local cache.
	if err := os.RemoveAll(assetDir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(repo, ".dvc", "cache")); err != nil {
		t.Fatal(err)
	}

	fetched, checkedOut, err := eng.Pull(ctx, []string{ptrPath})
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if fetched != 3 || checkedOut != 2 {
		t.Fatalf("expected fetched=3 checkedOut=2, got fetched=%d checkedOut=%d", fetched, checkedOut)
	}

	got1, err := os.ReadFile(filepath.Join(assetDir, "cut.mp4"))
	if err != nil || string(got1) != "video-bytes-1" {
		t.Fatalf("restored cut.mp4 mismatch: %q, err=%v", string(got1), err)
	}
	got2, err := os.ReadFile(filepath.Join(assetDir, "sub", "audio.wav"))
	if err != nil || string(got2) != "audio-bytes-2" {
		t.Fatalf("restored audio.wav mismatch: %q, err=%v", string(got2), err)
	}
}

func newTestEngine(t *testing.T) (string, *Engine, *memRemote) {
	t.Helper()
	repo := t.TempDir()
	rem := &memRemote{objs: make(map[string][]byte)}
	eng := &Engine{RepoRoot: repo, Cache: cache.Open(repo, ""), Remote: rem, Jobs: 2}
	return repo, eng, rem
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readManifest(t *testing.T, eng *Engine, dirHash string) []dvc.DirEntry {
	t.Helper()
	p, ok, err := eng.Cache.Lookup(dirHash)
	if err != nil || !ok {
		t.Fatalf("manifest %s not in cache: ok=%v err=%v", dirHash, ok, err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := dvc.ParseDirManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestAddSkipsVCSAndDvcMetadata(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	assetDir := filepath.Join(repo, "assets")
	writeFile(t, filepath.Join(assetDir, "a.txt"), "aaa")
	writeFile(t, filepath.Join(assetDir, ".git", "HEAD"), "ref: refs/heads/main")
	writeFile(t, filepath.Join(assetDir, ".dvc", "config"), "[core]")
	writeFile(t, filepath.Join(assetDir, ".gvc", "config"), "[core]")

	_, out, err := eng.Add(assetDir)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if out.NFiles != 1 {
		t.Fatalf("NFiles = %d, want 1 (metadata must be skipped)", out.NFiles)
	}
	entries := readManifest(t, eng, out.MD5)
	if len(entries) != 1 || entries[0].RelPath != "a.txt" {
		t.Fatalf("manifest entries = %+v, want only a.txt", entries)
	}
}

func TestAddRejectsRepoRootAndOutsidePaths(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	writeFile(t, filepath.Join(repo, "a.txt"), "aaa")

	if _, _, err := eng.Add(repo); err == nil || !strings.Contains(err.Error(), "repository root") {
		t.Fatalf("Add(repoRoot) = %v, want repository-root error", err)
	}
	sibling := filepath.Join(filepath.Dir(repo), filepath.Base(repo)+".dvc")
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("Add(repoRoot) must not write pointer outside repo (%s)", sibling)
	}

	parent := filepath.Dir(repo)
	if _, _, err := eng.Add(parent); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("Add(parent) = %v, want outside error", err)
	}
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "b.txt"), "bbb")
	if _, _, err := eng.Add(outside); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("Add(outside) = %v, want outside error", err)
	}

	writeFile(t, filepath.Join(repo, ".dvc", "config"), "[core]")
	if _, _, err := eng.Add(filepath.Join(repo, ".dvc", "config")); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("Add(.dvc/config) = %v, want metadata error", err)
	}
	if _, _, err := eng.Add(filepath.Join(repo, "a.txt", "..")); err == nil {
		t.Fatal("Add(resolved repo root) must fail")
	}
}

func TestStatusAndFSCKDetectMissingAndCorruptObjects(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()
	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "one.bin"), "first object")
	writeFile(t, filepath.Join(dataDir, "two.bin"), "second object")
	ptr, out, err := eng.Add(dataDir)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, _, err := eng.Push(ctx, []string{ptr}); err != nil {
		t.Fatalf("Push: %v", err)
	}
	entries := readManifest(t, eng, out.MD5)
	if len(entries) != 2 {
		t.Fatalf("manifest has %d entries, want 2", len(entries))
	}
	victim := entries[0].MD5
	victimPath, ok, err := eng.Cache.Lookup(victim)
	if err != nil || !ok {
		t.Fatalf("victim not in cache: ok=%v err=%v", ok, err)
	}

	// Healthy baseline.
	items, err := eng.Status(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(items) != 1 || !items[0].InCache || !items[0].InRemote || items[0].MissingObjs != 0 || items[0].MissingRemote != 0 {
		t.Fatalf("healthy status = %+v", items)
	}
	if res, err := eng.FSCK(ctx, []string{ptr}, true); err != nil || !res.OK() {
		t.Fatalf("healthy fsck: %+v err=%v", res, err)
	}

	// Missing member object must fail status (with a count) and fsck.
	if err := os.Remove(victimPath); err != nil {
		t.Fatal(err)
	}
	items, err = eng.Status(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if items[0].InCache || items[0].MissingObjs != 1 {
		t.Fatalf("status with missing member = %+v, want InCache=false MissingObjs=1", items[0])
	}
	if !items[0].InRemote {
		t.Fatalf("status cloud = %+v, want InRemote=true (remote still intact)", items[0])
	}
	res, err := eng.FSCK(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("FSCK: %v", err)
	}
	if res.OK() || len(res.MissingLocal) != 1 || res.MissingLocal[0] != victim {
		t.Fatalf("fsck missing = %+v, want MissingLocal=[%s]", res, victim)
	}

	// Pull restores the missing object from the remote.
	if _, _, err := eng.Pull(ctx, []string{ptr}); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if res, err := eng.FSCK(ctx, []string{ptr}, false); err != nil || !res.OK() {
		t.Fatalf("fsck after pull: %+v err=%v", res, err)
	}

	// Corrupt bytes in the cache: fsck reports corrupt, push refuses.
	victimPath, _, _ = eng.Cache.Lookup(victim)
	if err := os.Chmod(victimPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victimPath, []byte("corrupted bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = eng.FSCK(ctx, []string{ptr}, false)
	if err != nil {
		t.Fatalf("FSCK: %v", err)
	}
	if len(res.Corrupt) != 1 || res.Corrupt[0] != victim {
		t.Fatalf("fsck corrupt = %+v, want Corrupt=[%s]", res, victim)
	}
	if _, _, err := eng.Push(ctx, []string{ptr}); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("Push with corrupt cache object = %v, want corrupt error", err)
	}

	// Pull heals corrupt cache objects by re-fetching them from the remote.
	if _, _, err := eng.Pull(ctx, []string{ptr}); err != nil {
		t.Fatalf("Pull with corrupt cache object: %v", err)
	}
	if res, err := eng.FSCK(ctx, []string{ptr}, false); err != nil || !res.OK() {
		t.Fatalf("fsck after healing pull: %+v err=%v", res, err)
	}

	// Delete a member object from the remote: cloud status/fsck must notice.
	rem.mu.Lock()
	delete(rem.objs, victim)
	rem.mu.Unlock()
	items, err = eng.Status(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if items[0].InRemote || items[0].MissingRemote != 1 {
		t.Fatalf("cloud status = %+v, want InRemote=false MissingRemote=1", items[0])
	}
	res, err = eng.FSCK(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("FSCK cloud: %v", err)
	}
	if len(res.MissingRemote) != 1 || res.MissingRemote[0] != victim {
		t.Fatalf("fsck cloud = %+v, want MissingRemote=[%s]", res, victim)
	}
}

func TestGCRemovesOnlyUnreferencedObjects(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	ctx := context.Background()
	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "a.txt"), "keep me")
	ptr, _, err := eng.Add(dataDir)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	orphan, _, err := eng.Cache.PutReader(strings.NewReader("orphan bytes"), "")
	if err != nil {
		t.Fatal(err)
	}

	dry, err := eng.GC(ctx, []string{ptr}, true)
	if err != nil {
		t.Fatalf("GC dry: %v", err)
	}
	if dry.Removed != 1 || len(dry.RemovedList) != 1 || dry.RemovedList[0] != orphan {
		t.Fatalf("GC dry = %+v, want only %s removed", dry, orphan)
	}
	if !eng.Cache.Has(orphan) {
		t.Fatal("GC dry must not delete anything")
	}

	real, err := eng.GC(ctx, []string{ptr}, false)
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if real.Removed != 1 || real.Keep == 0 {
		t.Fatalf("GC = %+v", real)
	}
	if eng.Cache.Has(orphan) {
		t.Fatal("orphan object survived gc")
	}
	if _, err := eng.FSCK(ctx, []string{ptr}, false); err != nil {
		t.Fatalf("FSCK after gc: %v", err)
	}

	// Refuses to run when a referenced manifest is missing from the cache.
	pf, err := dvc.ReadPointer(ptr)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath, _, _ := eng.Cache.Lookup(pf.Outs[0].MD5)
	if err := os.Remove(manifestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.GC(ctx, []string{ptr}, false); err == nil || !strings.Contains(err.Error(), "cannot gc") {
		t.Fatalf("GC with missing manifest = %v, want cannot gc error", err)
	}
}

func TestCheckoutRejectsEscapingPaths(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	payload := []byte("payload")
	hash, _, err := eng.Cache.PutReader(bytes.NewReader(payload), "")
	if err != nil {
		t.Fatal(err)
	}

	// Relative path escaping the repo via pointer `path`.
	ptr := filepath.Join(repo, "evil.dvc")
	writeFile(t, ptr, "outs:\n- md5: "+hash+"\n  size: 7\n  hash: md5\n  path: ../../escaped.txt\n")
	escaped := filepath.Join(filepath.Dir(repo), "escaped.txt")
	_ = os.Remove(escaped)
	if _, err := eng.Checkout([]string{ptr}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("Checkout escaping path = %v, want refusing error", err)
	}
	if _, err := os.Stat(escaped); !os.IsNotExist(err) {
		t.Fatalf("Checkout wrote outside the repo: %s", escaped)
	}

	// Absolute path in pointer.
	absTarget := filepath.Join(t.TempDir(), "abs-escape.txt")
	ptrAbs := filepath.Join(repo, "evil-abs.dvc")
	writeFile(t, ptrAbs, "outs:\n- md5: "+hash+"\n  size: 7\n  hash: md5\n  path: "+absTarget+"\n")
	if _, err := eng.Checkout([]string{ptrAbs}); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("Checkout absolute path = %v, want absolute error", err)
	}
	if _, err := os.Stat(absTarget); !os.IsNotExist(err) {
		t.Fatalf("Checkout wrote to absolute path: %s", absTarget)
	}

	// Escaping relpath inside a .dir manifest.
	manifest := []byte(`[{"md5": "` + hash + `", "relpath": "../evil-member.txt"}]`)
	sum := md5.Sum(manifest)
	dirHash := hex.EncodeToString(sum[:]) + ".dir"
	if _, err := eng.Cache.PutBytes(manifest, dirHash); err != nil {
		t.Fatal(err)
	}
	ptrDir := filepath.Join(repo, "evil-dir.dvc")
	writeFile(t, ptrDir, "outs:\n- md5: "+dirHash+"\n  size: 7\n  nfiles: 1\n  hash: md5\n  path: assets\n")
	escapedMember := filepath.Join(repo, "evil-member.txt")
	if _, err := eng.Checkout([]string{ptrDir}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("Checkout escaping manifest relpath = %v, want refusing error", err)
	}
	if _, err := os.Stat(escapedMember); !os.IsNotExist(err) {
		t.Fatalf("Checkout wrote escaping manifest member: %s", escapedMember)
	}
}

// strictRemote verifies that a .dir manifest is only uploaded after every
// member object it references already exists on the remote.
type strictRemote struct {
	*memRemote
	sawManifest bool
}

func (s *strictRemote) Put(ctx context.Context, hash string, srcPath string) error {
	if strings.HasSuffix(hash, ".dir") {
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		entries, err := dvc.ParseDirManifest(data)
		if err != nil {
			return err
		}
		s.mu.Lock()
		for _, e := range entries {
			if _, ok := s.objs[e.MD5]; !ok {
				s.mu.Unlock()
				return fmt.Errorf("manifest %s uploaded before member %s", hash, e.MD5)
			}
		}
		s.sawManifest = true
		s.mu.Unlock()
	} else {
		// Give manifests a chance to overtake slow leaf uploads if the engine
		// ever goes back to uploading them in the same worker pool.
		time.Sleep(5 * time.Millisecond)
	}
	return s.memRemote.Put(ctx, hash, srcPath)
}

func TestPushUploadsLeavesBeforeManifests(t *testing.T) {
	repo, eng, mem := newTestEngine(t)
	eng.Jobs = 4
	eng.Remote = &strictRemote{memRemote: mem}
	dataDir := filepath.Join(repo, "data")
	var names []string
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("file-%02d.bin", i)
		names = append(names, name)
		writeFile(t, filepath.Join(dataDir, name), fmt.Sprintf("payload %d", i))
	}
	ptr, _, err := eng.Add(dataDir)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	pushed, _, err := eng.Push(context.Background(), []string{ptr})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if pushed != len(names)+1 {
		t.Fatalf("pushed = %d, want %d", pushed, len(names)+1)
	}
	sr := eng.Remote.(*strictRemote)
	sr.mu.Lock()
	saw := sr.sawManifest
	sr.mu.Unlock()
	if !saw {
		t.Fatal("remote never saw a manifest upload")
	}
}

func TestRepeatedAddIsStable(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "a.txt"), "aaa")
	writeFile(t, filepath.Join(dataDir, "sub", "b.txt"), "bbb")
	_, out1, err := eng.Add(dataDir)
	if err != nil {
		t.Fatalf("Add 1: %v", err)
	}
	ptr, out2, err := eng.Add(dataDir)
	if err != nil {
		t.Fatalf("Add 2: %v", err)
	}
	if out1.MD5 != out2.MD5 || out1.NFiles != out2.NFiles {
		t.Fatalf("Add not stable: %+v vs %+v", out1, out2)
	}
	gi, err := os.ReadFile(filepath.Join(repo, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gi)) != "/data" {
		t.Fatalf(".gitignore = %q, want single /data entry", gi)
	}
	_ = ptr

	entries := readManifest(t, eng, out1.MD5)
	if len(entries) != 2 || entries[0].RelPath != "a.txt" || entries[1].RelPath != "sub/b.txt" {
		t.Fatalf("manifest entries = %+v, want a.txt then sub/b.txt", entries)
	}
}
