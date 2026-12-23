package engine

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/detailyang/gvc/internal/cache"
	"github.com/detailyang/gvc/internal/gvc"
	"github.com/detailyang/gvc/internal/remote"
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
func (m *memRemote) WalkObjects(_ context.Context, fn func(remote.Object) error) error {
	m.mu.Lock()
	objs := make([]remote.Object, 0, len(m.objs))
	for h, data := range m.objs {
		objs = append(objs, remote.Object{Hash: h, Size: int64(len(data))})
	}
	m.mu.Unlock()
	for _, obj := range objs {
		if err := fn(obj); err != nil {
			return err
		}
	}
	return nil
}
func (m *memRemote) Delete(_ context.Context, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objs, hash)
	return nil
}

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
	if err := os.RemoveAll(eng.Cache.Root); err != nil {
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

func readManifest(t *testing.T, eng *Engine, dirHash string) []gvc.DirEntry {
	t.Helper()
	p, ok, err := eng.Cache.Lookup(dirHash)
	if err != nil || !ok {
		t.Fatalf("manifest %s not in cache: ok=%v err=%v", dirHash, ok, err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := gvc.ParseDirManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestAddSkipsVCSAndGvcMetadata(t *testing.T) {
	repo, eng, _ := newTestEngine(t)
	assetDir := filepath.Join(repo, "assets")
	writeFile(t, filepath.Join(assetDir, "a.txt"), "aaa")
	writeFile(t, filepath.Join(assetDir, ".git", "HEAD"), "ref: refs/heads/main")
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
	sibling := filepath.Join(filepath.Dir(repo), filepath.Base(repo)+".gvc")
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

	writeFile(t, filepath.Join(repo, ".gvc", "config"), "[core]")
	if _, _, err := eng.Add(filepath.Join(repo, ".gvc", "config")); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("Add(.gvc/config) = %v, want metadata error", err)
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
	pf, err := gvc.ReadPointer(ptr)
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
	ptr := filepath.Join(repo, "evil.gvc")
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
	ptrAbs := filepath.Join(repo, "evil-abs.gvc")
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
	ptrDir := filepath.Join(repo, "evil-dir.gvc")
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
		entries, err := gvc.ParseDirManifest(data)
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

func TestRemoveUntracksAndOptionallyDeletesOuts(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	f1 := filepath.Join(repo, "a.bin")
	f2 := filepath.Join(repo, "b.bin")
	writeFile(t, f1, "payload-a")
	writeFile(t, f2, "payload-b")
	writeFile(t, filepath.Join(repo, ".gitignore"), "*.log\n")

	p1, out1, err := eng.Add(f1)
	if err != nil {
		t.Fatal(err)
	}
	p2, out2, err := eng.Add(f2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{p1, p2}); err != nil {
		t.Fatal(err)
	}

	// Remove p1 without --outs: pointer gone, .gitignore cleaned, file kept, cache/remote untouched.
	res1, err := eng.Remove([]string{p1}, false)
	if err != nil {
		t.Fatalf("Remove p1: %v", err)
	}
	if res1.PointersRemoved != 1 || res1.OutsRemoved != 0 {
		t.Fatalf("res1 = %+v", res1)
	}
	if _, err := os.Stat(p1); !os.IsNotExist(err) {
		t.Fatalf("pointer %s still exists", p1)
	}
	if _, err := os.Stat(f1); err != nil {
		t.Fatalf("output %s should be kept without --outs: %v", f1, err)
	}
	if !eng.Cache.Has(out1.MD5) {
		t.Fatal("cache object should not be touched by Remove")
	}
	if ok, _ := rem.Exists(ctx, out1.MD5); !ok {
		t.Fatal("remote object should not be touched by Remove")
	}

	// Remove p2 with --outs: pointer and workspace file both removed.
	res2, err := eng.Remove([]string{p2}, true)
	if err != nil {
		t.Fatalf("Remove p2 --outs: %v", err)
	}
	if res2.PointersRemoved != 1 || res2.OutsRemoved != 1 {
		t.Fatalf("res2 = %+v", res2)
	}
	if _, err := os.Stat(f2); !os.IsNotExist(err) {
		t.Fatalf("output %s should be deleted with --outs", f2)
	}
	_ = out2

	gi, err := os.ReadFile(filepath.Join(repo, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gi)) != "*.log" {
		t.Fatalf(".gitignore = %q, want only *.log", gi)
	}
}

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestGCCloudWithGitHistoryAndRemoteManifestFallback(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	runGitTest(t, repo, "init", "-b", "main")

	// Commit 1 (tagged v1): directory dataset v1.
	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "v1.bin"), "dataset-v1")
	ptrDir, outV1, err := eng.Add(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrDir}); err != nil {
		t.Fatal(err)
	}
	v1MemberHash := readManifest(t, eng, outV1.MD5)[0].MD5
	runGitTest(t, repo, "add", "data.gvc", ".gitignore")
	runGitTest(t, repo, "commit", "-m", "v1")
	runGitTest(t, repo, "tag", "v1")

	// Branch feature: extra file feat.bin.
	runGitTest(t, repo, "checkout", "-b", "feature")
	featPath := filepath.Join(repo, "feat.bin")
	writeFile(t, featPath, "feature-branch-data")
	ptrFeat, outFeat, err := eng.Add(featPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrFeat}); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "feat.bin.gvc", ".gitignore")
	runGitTest(t, repo, "commit", "-m", "feature")

	// Back to main: update dataset to v2 (so v1 is only on tag v1).
	runGitTest(t, repo, "checkout", "main")
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dataDir, "v2.bin"), "dataset-v2")
	ptrDir2, outV2, err := eng.Add(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrDir2}); err != nil {
		t.Fatal(err)
	}
	v2MemberHash := readManifest(t, eng, outV2.MD5)[0].MD5
	runGitTest(t, repo, "add", "data.gvc", ".gitignore")
	runGitTest(t, repo, "commit", "-m", "v2")

	// Plant an unreferenced orphan object on the remote and in local cache.
	orphanHash, _, err := eng.Cache.PutReader(strings.NewReader("orphan-remote-blob"), "")
	if err != nil {
		t.Fatal(err)
	}
	orphanPath, _, _ := eng.Cache.Lookup(orphanHash)
	if err := rem.Put(ctx, orphanHash, orphanPath); err != nil {
		t.Fatal(err)
	}

	// Remove v1's .dir manifest from local cache to prove cloud GC fetches it from remote.
	if _, _, err := eng.Cache.Remove(outV1.MD5); err != nil {
		t.Fatal(err)
	}

	// Cloud GC preserving workspace + all-branches + all-tags must keep v1, v2, and feature, deleting ONLY orphan.
	res, err := eng.GCWithOptions(ctx, []string{ptrDir2}, GCOptions{
		Cloud:       true,
		Workspace:   true,
		AllBranches: true,
		AllTags:     true,
	})
	if err != nil {
		t.Fatalf("GCWithOptions all-branches+all-tags: %v", err)
	}
	if res.CloudRemoved != 1 || len(res.CloudRemovedList) != 1 || res.CloudRemovedList[0] != orphanHash {
		t.Fatalf("CloudRemoved = %+v, want only orphan %s", res, orphanHash)
	}
	for _, want := range []string{outV1.MD5, v1MemberHash, outV2.MD5, v2MemberHash, outFeat.MD5} {
		if ok, _ := rem.Exists(ctx, want); !ok {
			t.Fatalf("preserved remote object %s was unexpectedly deleted", want)
		}
	}

	// Workspace-only cloud GC deletes v1 (manifest + member) and feature, keeping only v2.
	resWS, err := eng.GCWithOptions(ctx, []string{ptrDir2}, GCOptions{
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("GCWithOptions workspace-only: %v", err)
	}
	if resWS.CloudRemoved != 3 || resWS.CloudKeep != 2 {
		t.Fatalf("workspace-only cloud gc = %+v, want removed=3 kept=2", resWS)
	}
	if ok, _ := rem.Exists(ctx, outV2.MD5); !ok {
		t.Fatal("v2 manifest should remain on remote")
	}
	if ok, _ := rem.Exists(ctx, v2MemberHash); !ok {
		t.Fatal("v2 member should remain on remote")
	}
	if ok, _ := rem.Exists(ctx, outFeat.MD5); ok {
		t.Fatal("feature object should have been deleted by workspace-only cloud gc")
	}
}

func TestGCLocalReportsAllMissingManifests(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	dirA := filepath.Join(repo, "a")
	dirB := filepath.Join(repo, "b")
	writeFile(t, filepath.Join(dirA, "a.txt"), "alpha")
	writeFile(t, filepath.Join(dirB, "b.txt"), "bravo")
	ptrA, outA, err := eng.Add(dirA)
	if err != nil {
		t.Fatal(err)
	}
	ptrB, outB, err := eng.Add(dirB)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrA, ptrB}); err != nil {
		t.Fatal(err)
	}
	memberA := readManifest(t, eng, outA.MD5)[0].MD5
	memberB := readManifest(t, eng, outB.MD5)[0].MD5

	if _, _, err := eng.Cache.Remove(outA.MD5); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Cache.Remove(outB.MD5); err != nil {
		t.Fatal(err)
	}

	orphan, _, err := eng.Cache.PutReader(strings.NewReader("local-orphan"), "")
	if err != nil {
		t.Fatal(err)
	}

	res, err := eng.GC(ctx, []string{ptrA, ptrB}, true)
	if err == nil || !strings.Contains(err.Error(), "cannot gc") {
		t.Fatalf("local GC with missing manifests = %v, want cannot gc error", err)
	}
	if !strings.Contains(err.Error(), outA.MD5) || !strings.Contains(err.Error(), outB.MD5) {
		t.Fatalf("local GC error %q, want both missing manifests %s and %s", err, outA.MD5, outB.MD5)
	}
	if !strings.Contains(err.Error(), ptrA) || !strings.Contains(err.Error(), ptrB) {
		t.Fatalf("local GC error %q, want both pointer paths", err)
	}
	if len(res.MissingManifests) != 2 {
		t.Fatalf("MissingManifests = %+v, want 2 entries", res.MissingManifests)
	}
	if !eng.Cache.Has(orphan) || !eng.Cache.Has(memberA) || !eng.Cache.Has(memberB) {
		t.Fatal("local GC must not delete anything when manifests are missing from cache")
	}
	if ok, _ := rem.Exists(ctx, memberA); !ok {
		t.Fatal("local GC must not touch remote objects")
	}

	// Manifest present on the remote is still not enough for local-only GC:
	// the remote is not consulted, so fetch remains required.
	if ok, _ := rem.Exists(ctx, outA.MD5); !ok {
		t.Fatal("setup: manifest A should still be on the remote")
	}
}

func TestGCCloudPreservesMembersWhenManifestMissingLocally(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "keep.bin"), "keep-bytes")
	ptr, out, err := eng.Add(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptr}); err != nil {
		t.Fatal(err)
	}
	member := readManifest(t, eng, out.MD5)[0].MD5

	orphanHash, _, err := eng.Cache.PutReader(strings.NewReader("cloud-orphan"), "")
	if err != nil {
		t.Fatal(err)
	}
	orphanPath, _, _ := eng.Cache.Lookup(orphanHash)
	if err := rem.Put(ctx, orphanHash, orphanPath); err != nil {
		t.Fatal(err)
	}

	if _, _, err := eng.Cache.Remove(out.MD5); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Cache.Remove(member); err != nil {
		t.Fatal(err)
	}

	dry, err := eng.GCWithOptions(ctx, []string{ptr}, GCOptions{
		DryRun:    true,
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("cloud GC dry with remote manifest: %v", err)
	}
	if len(dry.MissingManifests) != 0 {
		t.Fatalf("MissingManifests = %+v, want none when remote still has the manifest", dry.MissingManifests)
	}
	if dry.CloudRemoved != 1 || len(dry.CloudRemovedList) != 1 || dry.CloudRemovedList[0] != orphanHash {
		t.Fatalf("cloud GC dry = %+v, want only orphan %s", dry, orphanHash)
	}
	if ok, _ := rem.Exists(ctx, member); !ok {
		t.Fatal("dry-run must not delete remote member")
	}
	if ok, _ := rem.Exists(ctx, out.MD5); !ok {
		t.Fatal("dry-run must not delete remote manifest")
	}

	real, err := eng.GCWithOptions(ctx, []string{ptr}, GCOptions{
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("cloud GC with remote manifest: %v", err)
	}
	if real.CloudRemoved != 1 || real.CloudRemovedList[0] != orphanHash {
		t.Fatalf("cloud GC = %+v, want only orphan %s", real, orphanHash)
	}
	if ok, _ := rem.Exists(ctx, member); !ok {
		t.Fatal("cloud GC deleted a member whose manifest was recovered from the remote")
	}
	if ok, _ := rem.Exists(ctx, out.MD5); !ok {
		t.Fatal("cloud GC deleted a manifest that still exists on the remote")
	}
	if ok, _ := rem.Exists(ctx, orphanHash); ok {
		t.Fatal("orphan survived cloud GC")
	}
}

func TestGCCloudMissingManifestsLocalAndRemote(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	keepDir := filepath.Join(repo, "keep")
	lostDir := filepath.Join(repo, "lost")
	writeFile(t, filepath.Join(keepDir, "keep.bin"), "still-referenced")
	writeFile(t, filepath.Join(lostDir, "lost.bin"), "lost-member")
	ptrKeep, outKeep, err := eng.Add(keepDir)
	if err != nil {
		t.Fatal(err)
	}
	ptrLost, outLost, err := eng.Add(lostDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrKeep, ptrLost}); err != nil {
		t.Fatal(err)
	}
	keepMember := readManifest(t, eng, outKeep.MD5)[0].MD5
	lostMember := readManifest(t, eng, outLost.MD5)[0].MD5

	if _, _, err := eng.Cache.Remove(outLost.MD5); err != nil {
		t.Fatal(err)
	}
	rem.mu.Lock()
	delete(rem.objs, outLost.MD5)
	rem.mu.Unlock()

	dry, err := eng.GCWithOptions(ctx, []string{ptrKeep, ptrLost}, GCOptions{
		DryRun:    true,
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("cloud GC dry with lost manifest: %v", err)
	}
	if len(dry.MissingManifests) != 1 || dry.MissingManifests[0].Hash != outLost.MD5 || dry.MissingManifests[0].Source != ptrLost {
		t.Fatalf("MissingManifests = %+v, want %s for %s", dry.MissingManifests, outLost.MD5, ptrLost)
	}
	if !containsHash(dry.CloudRemovedList, lostMember) {
		t.Fatalf("dry-run cloud removed %v, want lost member %s listed as a deletion candidate", dry.CloudRemovedList, lostMember)
	}
	if containsHash(dry.CloudRemovedList, keepMember) || containsHash(dry.CloudRemovedList, outKeep.MD5) {
		t.Fatalf("dry-run cloud removed referenced objects: %v", dry.CloudRemovedList)
	}
	if ok, _ := rem.Exists(ctx, lostMember); !ok {
		t.Fatal("dry-run must not delete the lost member from the remote")
	}
	if ok, _ := rem.Exists(ctx, keepMember); !ok {
		t.Fatal("dry-run must not delete the kept member from the remote")
	}

	real, err := eng.GCWithOptions(ctx, []string{ptrKeep, ptrLost}, GCOptions{
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("cloud GC with lost manifest: %v", err)
	}
	if len(real.MissingManifests) != 1 || real.MissingManifests[0].Hash != outLost.MD5 {
		t.Fatalf("real MissingManifests = %+v", real.MissingManifests)
	}
	if ok, _ := rem.Exists(ctx, lostMember); ok {
		t.Fatal("lost member should have been deleted as unreferenced")
	}
	if ok, _ := rem.Exists(ctx, keepMember); !ok {
		t.Fatal("referenced member was deleted")
	}
	if ok, _ := rem.Exists(ctx, outKeep.MD5); !ok {
		t.Fatal("referenced manifest was deleted")
	}
}

func TestGCCloudReportsEveryMissingManifest(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	dirA := filepath.Join(repo, "lost-a")
	dirB := filepath.Join(repo, "lost-b")
	writeFile(t, filepath.Join(dirA, "a.bin"), "lost-a")
	writeFile(t, filepath.Join(dirB, "b.bin"), "lost-b")
	ptrA, outA, err := eng.Add(dirA)
	if err != nil {
		t.Fatal(err)
	}
	ptrB, outB, err := eng.Add(dirB)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrA, ptrB}); err != nil {
		t.Fatal(err)
	}
	memberA := readManifest(t, eng, outA.MD5)[0].MD5
	memberB := readManifest(t, eng, outB.MD5)[0].MD5

	for _, h := range []string{outA.MD5, outB.MD5} {
		if _, _, err := eng.Cache.Remove(h); err != nil {
			t.Fatal(err)
		}
		rem.mu.Lock()
		delete(rem.objs, h)
		rem.mu.Unlock()
	}

	res, err := eng.GCWithOptions(ctx, []string{ptrA, ptrB}, GCOptions{
		DryRun:    true,
		Cloud:     true,
		Workspace: true,
	})
	if err != nil {
		t.Fatalf("cloud GC dry with two lost manifests: %v", err)
	}
	if len(res.MissingManifests) != 2 {
		t.Fatalf("MissingManifests = %+v, want both lost manifests", res.MissingManifests)
	}
	got := map[string]string{}
	for _, m := range res.MissingManifests {
		got[m.Hash] = m.Source
	}
	if got[outA.MD5] != ptrA || got[outB.MD5] != ptrB {
		t.Fatalf("MissingManifests = %+v, want %s->%s and %s->%s", res.MissingManifests, outA.MD5, ptrA, outB.MD5, ptrB)
	}
	if !containsHash(res.CloudRemovedList, memberA) || !containsHash(res.CloudRemovedList, memberB) {
		t.Fatalf("dry-run cloud removed %v, want both lost members", res.CloudRemovedList)
	}
	if ok, _ := rem.Exists(ctx, memberA); !ok {
		t.Fatal("dry-run deleted lost member A")
	}
	if ok, _ := rem.Exists(ctx, memberB); !ok {
		t.Fatal("dry-run deleted lost member B")
	}
}

func containsHash(list []string, hash string) bool {
	for _, h := range list {
		if h == hash {
			return true
		}
	}
	return false
}

type existsErrRemote struct {
	*memRemote
	failHash string
}

func (r *existsErrRemote) Exists(ctx context.Context, hash string) (bool, error) {
	if hash == r.failHash {
		return false, errors.New("drive lookup failed")
	}
	return r.memRemote.Exists(ctx, hash)
}

type walkErrRemote struct {
	*memRemote
}

func (r *walkErrRemote) WalkObjects(context.Context, func(remote.Object) error) error {
	return errors.New("walk remote failed")
}

func TestGCCloudAbortsOnRemoteManifestLookupError(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	dataDir := filepath.Join(repo, "data")
	writeFile(t, filepath.Join(dataDir, "keep.bin"), "live-member")
	ptr, out, err := eng.Add(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptr}); err != nil {
		t.Fatal(err)
	}
	member := readManifest(t, eng, out.MD5)[0].MD5
	if _, _, err := eng.Cache.Remove(out.MD5); err != nil {
		t.Fatal(err)
	}

	eng.Remote = &existsErrRemote{memRemote: rem, failHash: out.MD5}
	res, err := eng.GCWithOptions(ctx, []string{ptr}, GCOptions{
		Cloud:     true,
		Workspace: true,
	})
	if err == nil || !strings.Contains(err.Error(), "drive lookup failed") {
		t.Fatalf("cloud GC lookup error = %v, want drive lookup failed", err)
	}
	if len(res.MissingManifests) != 0 {
		t.Fatalf("lookup error treated as lost manifest: %+v", res.MissingManifests)
	}
	if ok, _ := rem.Exists(ctx, member); !ok {
		t.Fatal("cloud GC deleted a live member after a remote lookup error")
	}
	if ok, _ := rem.Exists(ctx, out.MD5); !ok {
		t.Fatal("cloud GC deleted a live manifest after a remote lookup error")
	}
}

func TestGCCloudWarnsBeforeErrorAfterLostManifest(t *testing.T) {
	repo, eng, rem := newTestEngine(t)
	ctx := context.Background()

	keepDir := filepath.Join(repo, "keep")
	lostDir := filepath.Join(repo, "lost")
	writeFile(t, filepath.Join(keepDir, "keep.bin"), "still-referenced")
	writeFile(t, filepath.Join(lostDir, "lost.bin"), "lost-member")
	ptrKeep, outKeep, err := eng.Add(keepDir)
	if err != nil {
		t.Fatal(err)
	}
	ptrLost, outLost, err := eng.Add(lostDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.Push(ctx, []string{ptrKeep, ptrLost}); err != nil {
		t.Fatal(err)
	}
	keepMember := readManifest(t, eng, outKeep.MD5)[0].MD5
	lostMember := readManifest(t, eng, outLost.MD5)[0].MD5

	if _, _, err := eng.Cache.Remove(outLost.MD5); err != nil {
		t.Fatal(err)
	}
	rem.mu.Lock()
	delete(rem.objs, outLost.MD5)
	rem.mu.Unlock()

	var warn bytes.Buffer
	eng.Warn = &warn
	eng.Remote = &walkErrRemote{memRemote: rem}
	res, err := eng.GCWithOptions(ctx, []string{ptrKeep, ptrLost}, GCOptions{
		Cloud:     true,
		Workspace: true,
	})
	if err == nil || !strings.Contains(err.Error(), "walk remote failed") {
		t.Fatalf("cloud GC walk error = %v, want walk remote failed", err)
	}
	if len(res.MissingManifests) != 1 || res.MissingManifests[0].Hash != outLost.MD5 {
		t.Fatalf("MissingManifests = %+v, want %s", res.MissingManifests, outLost.MD5)
	}
	got := warn.String()
	if !strings.Contains(got, outLost.MD5) || !strings.Contains(got, ptrLost) {
		t.Fatalf("warnings %q, want lost manifest %s for %s", got, outLost.MD5, ptrLost)
	}
	if !strings.Contains(got, "may be deleted as unreferenced") {
		t.Fatalf("warnings %q, want member-risk explanation", got)
	}
	if ok, _ := rem.Exists(ctx, lostMember); !ok {
		t.Fatal("walk failure should not delete the lost member")
	}
	if ok, _ := rem.Exists(ctx, keepMember); !ok {
		t.Fatal("walk failure should not delete the kept member")
	}
}
