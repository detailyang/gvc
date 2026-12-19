package engine

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/detailyang/gvc/internal/cache"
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
