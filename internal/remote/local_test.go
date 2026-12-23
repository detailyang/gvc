package remote

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/detailyang/gvc/internal/gvc"
)

func md5Hex(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

func TestLocalPathAndIsLocalURL(t *testing.T) {
	tests := []struct {
		raw  string
		path string
		ok   bool
	}{
		{"/mnt/nas/store", "/mnt/nas/store", true},
		{"local:///mnt/nas/store", "/mnt/nas/store", true},
		{"local://./store", "./store", true},
		{"file:///var/tmp/store", "/var/tmp/store", true},
		{"./store", "./store", true},
		{"../store", "../store", true},
		{"~/store", "~/store", true},
		{"s3://bucket/prefix", "", false},
		{"gdrive://folderid", "", false},
		{"https://drive.google.com/drive/folders/abc", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := LocalPath(tc.raw)
		if ok != tc.ok || got != tc.path {
			t.Errorf("LocalPath(%q) = (%q,%v), want (%q,%v)", tc.raw, got, ok, tc.path, tc.ok)
		}
		if IsLocalURL(tc.raw) != tc.ok {
			t.Errorf("IsLocalURL(%q) != %v", tc.raw, tc.ok)
		}
	}
}

func TestLocalBackendPutExistsGetList(t *testing.T) {
	repoRoot := t.TempDir()
	remoteRoot := filepath.Join(t.TempDir(), "store") // does not exist yet; parent does
	ctx := context.Background()

	loc, err := NewLocal(remoteRoot, repoRoot)
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	if err := loc.Check(ctx); err != nil {
		t.Fatalf("Check before first push: %v", err)
	}

	payload := []byte("local remote payload")
	hash := md5Hex(payload)
	src := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := loc.Put(ctx, hash, src); err != nil {
		t.Fatalf("Put: %v", err)
	}
	objPath := filepath.Join(remoteRoot, "files", "md5", hash[:2], hash[2:])
	if st, err := os.Stat(objPath); err != nil || st.Mode().Perm() != 0o444 {
		t.Fatalf("remote object missing or not 0444: st=%v err=%v", st, err)
	}

	// Idempotent put of an existing object.
	if err := loc.Put(ctx, hash, src); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	ok, err := loc.Exists(ctx, hash)
	if err != nil || !ok {
		t.Fatalf("Exists: ok=%v err=%v", ok, err)
	}
	rc, err := loc.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != string(payload) {
		t.Fatalf("Get = %q, want %q", got, payload)
	}
	keys, err := loc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	wantKey := "files/md5/" + hash[:2] + "/" + hash[2:]
	if len(keys) != 1 || keys[0] != wantKey {
		t.Fatalf("List = %v, want [%s]", keys, wantKey)
	}

	// Put must refuse a source whose content does not match the hash.
	badSrc := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(badSrc, []byte("different bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	wrongHash := md5Hex([]byte("expected other bytes"))
	if err := loc.Put(ctx, wrongHash, badSrc); err == nil || !strings.Contains(err.Error(), "md5") {
		t.Fatalf("Put wrong hash: got %v, want md5 error", err)
	}
	if ok, _ := loc.Exists(ctx, wrongHash); ok {
		t.Fatal("mismatched object must not be committed to the remote")
	}

	// Legacy flat layout objects are readable.
	legacyPayload := []byte("legacy-object")
	legacyHash := md5Hex(legacyPayload)
	legacyPath := filepath.Join(remoteRoot, legacyHash[:2], legacyHash[2:])
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, legacyPayload, 0o444); err != nil {
		t.Fatal(err)
	}
	rc2, err := loc.Get(ctx, legacyHash)
	if err != nil {
		t.Fatalf("Get legacy: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != string(legacyPayload) {
		t.Fatalf("legacy Get = %q", got2)
	}

	// Check on a path that is a file must fail.
	fileRemote, err := NewLocal(badSrc, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := fileRemote.Check(ctx); err == nil {
		t.Fatal("Check must fail when the remote root is a regular file")
	}
}

func TestLocalRelativePathResolvesAgainstRepoRoot(t *testing.T) {
	repoRoot := t.TempDir()
	loc, err := NewLocal("local://./store", repoRoot)
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	if want := filepath.Join(repoRoot, "store"); loc.Root() != want {
		t.Fatalf("Root() = %s, want %s", loc.Root(), want)
	}
	if _, err := NewLocal("local://./store", ""); err == nil {
		t.Fatal("relative local remote without repo root must fail")
	}
}

func TestOpenDispatchesLocalRemote(t *testing.T) {
	repoRoot := t.TempDir()
	raw := filepath.Join(t.TempDir(), "lane")
	backend, err := Open(context.Background(), &gvc.RemoteConfig{URL: raw, RepoRoot: repoRoot}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if backend.Scheme() != "local" {
		t.Fatalf("Scheme = %q, want local", backend.Scheme())
	}
}

func TestLocalWalkObjectsAndDelete(t *testing.T) {
	repoRoot := t.TempDir()
	remoteRoot := filepath.Join(t.TempDir(), "store")
	ctx := context.Background()

	loc, err := NewLocal(remoteRoot, repoRoot)
	if err != nil {
		t.Fatal(err)
	}

	p1 := []byte("canonical-object-1")
	h1 := md5Hex(p1)
	src1 := filepath.Join(t.TempDir(), "o1")
	if err := os.WriteFile(src1, p1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := loc.Put(ctx, h1, src1); err != nil {
		t.Fatal(err)
	}

	// Legacy flat object + non-CAS junk file (must be ignored by WalkObjects).
	p2 := []byte("legacy-object-2")
	h2 := md5Hex(p2)
	legacyPath := filepath.Join(remoteRoot, h2[:2], h2[2:])
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, p2, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteRoot, "README.txt"), []byte("ignore me"), 0o644); err != nil {
		t.Fatal(err)
	}

	seen := map[string]int64{}
	if err := loc.WalkObjects(ctx, func(obj Object) error {
		seen[obj.Hash] = obj.Size
		return nil
	}); err != nil {
		t.Fatalf("WalkObjects: %v", err)
	}
	if len(seen) != 2 || seen[h1] != int64(len(p1)) || seen[h2] != int64(len(p2)) {
		t.Fatalf("WalkObjects = %v, want {%s:%d, %s:%d}", seen, h1, len(p1), h2, len(p2))
	}

	if err := loc.Delete(ctx, h1); err != nil {
		t.Fatalf("Delete canonical: %v", err)
	}
	if err := loc.Delete(ctx, h2); err != nil {
		t.Fatalf("Delete legacy: %v", err)
	}
	// Deleting a missing hash is a no-op.
	if err := loc.Delete(ctx, h1); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	if ok, _ := loc.Exists(ctx, h1); ok {
		t.Fatal("h1 still exists after Delete")
	}
	if ok, _ := loc.Exists(ctx, h2); ok {
		t.Fatal("h2 still exists after Delete")
	}
}
