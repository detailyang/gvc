package cache

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func putString(t *testing.T, s *Store, content string) string {
	t.Helper()
	hash, _, err := s.PutReader(strings.NewReader(content), "")
	if err != nil {
		t.Fatalf("PutReader: %v", err)
	}
	return hash
}

func TestVerifyDetectsCorruption(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	hash := putString(t, s, "hello cache")
	if err := s.Verify(hash); err != nil {
		t.Fatalf("Verify fresh object: %v", err)
	}

	// Missing object must be reported as ErrObjectNotFound.
	if err := s.Verify(strings.Repeat("0", 32)); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("Verify missing: got %v, want ErrObjectNotFound", err)
	}

	// Corrupt bytes under the same hash name must fail verification.
	p, ok, err := s.Lookup(hash)
	if err != nil || !ok {
		t.Fatalf("Lookup: ok=%v err=%v", ok, err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("evil bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = s.Verify(hash)
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("Verify corrupt: got %v, want corrupt error", err)
	}
}

func TestCheckoutDefaultCopiesAndProtectsCache(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	hash := putString(t, s, "payload-v1")
	cachePath, _, err := s.Lookup(hash)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(cachePath); err != nil || st.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode = %o err=%v, want 0444", st.Mode().Perm(), err)
	}

	ws := filepath.Join(t.TempDir(), "nested", "file.bin")
	if err := s.CheckoutFile(hash, ws); err != nil {
		t.Fatalf("CheckoutFile: %v", err)
	}
	wsInfo, err := os.Stat(ws)
	if err != nil {
		t.Fatal(err)
	}
	cacheInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(wsInfo, cacheInfo) {
		t.Fatal("default checkout must copy, not hardlink to the cache object")
	}
	if wsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("workspace file mode = %o, want 0644", wsInfo.Mode().Perm())
	}
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode changed to %o, want 0444", cacheInfo.Mode().Perm())
	}

	// Editing the workspace file must never touch the cache object.
	if err := os.WriteFile(ws, []byte("edited-in-workspace"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(hash); err != nil {
		t.Fatalf("cache object changed after workspace edit: %v", err)
	}

	// Overwriting an existing (even read-only) destination works.
	ro := filepath.Join(t.TempDir(), "ro.bin")
	if err := os.WriteFile(ro, []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckoutFile(hash, ro); err != nil {
		t.Fatalf("CheckoutFile over read-only dst: %v", err)
	}
	got, _ := os.ReadFile(ro)
	if string(got) != "payload-v1" {
		t.Fatalf("restored content = %q", got)
	}
}

func TestCheckoutRefusesCorruptCacheObject(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	hash := putString(t, s, "good-bytes")
	p, _, err := s.Lookup(hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "out.bin")
	err = s.CheckoutFile(hash, dst)
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("CheckoutFile corrupt: got %v, want corrupt error", err)
	}
	if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("corrupt object must not be materialized; dst stat err=%v", statErr)
	}
}

func TestCheckoutHardlinkOptIn(t *testing.T) {
	s := &Store{Root: t.TempDir(), Hardlink: true}
	hash := putString(t, s, "linked-bytes")
	cachePath, _, err := s.Lookup(hash)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "linked.bin")
	if err := s.CheckoutFile(hash, dst); err != nil {
		t.Fatalf("CheckoutFile: %v", err)
	}
	wsInfo, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	cacheInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(wsInfo, cacheInfo) {
		t.Fatal("Hardlink mode must link the cache object into the workspace")
	}
	if wsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("hardlink workspace file must be writable, mode=%o", wsInfo.Mode().Perm())
	}
}

func TestSetType(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	s.SetType("reflink,copy")
	if s.Hardlink {
		t.Fatal("reflink,copy must keep copy mode")
	}
	s.SetType("hardlink,copy")
	if !s.Hardlink {
		t.Fatal("hardlink must enable link mode")
	}
	s.SetType("")
	if s.Hardlink {
		t.Fatal("empty type must reset to copy default")
	}
}

func TestWalkAndRemoveBothLayouts(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	v3 := putString(t, s, "modern-object")

	legacyHash := "abcdefabcdefabcdefabcdefabcdefab"
	legacyPath, err := s.LegacyObjectPath(legacyHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, []byte("legacy-object"), 0o444); err != nil {
		t.Fatal(err)
	}
	// Temp/junk entries must be ignored by Walk.
	if err := os.WriteFile(filepath.Join(s.Root, "not-a-hash"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(s.Root, "files", "md5", ".tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "gvc-123.tmp"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	found := map[string]bool{}
	if err := s.Walk(func(o Object) error {
		found[o.Hash] = true
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if !found[v3] || !found[legacyHash] || len(found) != 2 {
		t.Fatalf("Walk found %v, want exactly %s and %s", found, v3, legacyHash)
	}

	freed, removed, err := s.Remove(v3)
	if err != nil || !removed || freed == 0 {
		t.Fatalf("Remove v3: freed=%d removed=%v err=%v", freed, removed, err)
	}
	if s.Has(v3) {
		t.Fatal("v3 object still present after Remove")
	}
	if _, removed, err := s.Remove(v3); err != nil || removed {
		t.Fatalf("Remove missing should be a no-op: removed=%v err=%v", removed, err)
	}
	if !s.Has(legacyHash) {
		t.Fatal("removing v3 must not touch legacy object")
	}
}
