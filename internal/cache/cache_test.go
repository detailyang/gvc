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

func TestCheckoutDefaultZeroCopyAndProtectsCache(t *testing.T) {
	base := t.TempDir()
	s := &Store{Root: filepath.Join(base, "cache")}
	hash := putString(t, s, "payload-v1")
	cachePath, _, err := s.Lookup(hash)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(cachePath); err != nil || st.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode = %o err=%v, want 0444", st.Mode().Perm(), err)
	}

	ws := filepath.Join(base, "ws", "nested", "file.bin")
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
	// Default strategy is reflink -> hardlink -> copy.
	// On reflink-capable FS, ws is an independent CoW clone (0644) and cache stays 0444.
	// On non-reflink FS (e.g. ext4), ws hardlinks to cache and BOTH stay 0444 read-only.
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode changed to %o, want 0444", cacheInfo.Mode().Perm())
	}
	if os.SameFile(wsInfo, cacheInfo) {
		if wsInfo.Mode().Perm() != 0o444 {
			t.Fatalf("hardlinked workspace file mode = %o, want 0444 read-only protection", wsInfo.Mode().Perm())
		}
	} else {
		if wsInfo.Mode().Perm() != 0o644 {
			t.Fatalf("reflinked/copied workspace file mode = %o, want 0644", wsInfo.Mode().Perm())
		}
	}

	// Overwriting an existing (even read-only) destination works.
	ro := filepath.Join(base, "ro.bin")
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

func TestCheckoutCopyMode(t *testing.T) {
	base := t.TempDir()
	s := &Store{Root: filepath.Join(base, "cache")}
	s.SetType("copy")
	hash := putString(t, s, "payload-copy")
	cachePath, _, err := s.Lookup(hash)
	if err != nil {
		t.Fatal(err)
	}

	ws := filepath.Join(base, "ws", "file.bin")
	if err := s.CheckoutFile(hash, ws); err != nil {
		t.Fatalf("CheckoutFile copy: %v", err)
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
		t.Fatal("copy mode must not hardlink to the cache object")
	}
	if wsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("workspace file mode = %o, want 0644", wsInfo.Mode().Perm())
	}
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode = %o, want 0444", cacheInfo.Mode().Perm())
	}
	if err := os.WriteFile(ws, []byte("edited-in-workspace"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(hash); err != nil {
		t.Fatalf("cache object changed after workspace edit: %v", err)
	}
}

func TestCheckoutRefusesCorruptCacheObject(t *testing.T) {
	for _, mode := range []string{"", "hardlink,copy", "copy"} {
		s := &Store{Root: t.TempDir()}
		s.SetType(mode)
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
		if err == nil || !errors.Is(err, ErrObjectCorrupt) {
			t.Fatalf("mode=%q CheckoutFile corrupt: got %v, want ErrObjectCorrupt", mode, err)
		}
		if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("mode=%q corrupt object must not be materialized; dst stat err=%v", mode, statErr)
		}
	}
}

func TestPutFileZeroCopyAndDeduplicate(t *testing.T) {
	base := t.TempDir()
	s := &Store{Root: filepath.Join(base, "cache")}
	s.SetType("hardlink,copy")

	ws := filepath.Join(base, "ws", "data.bin")
	if err := os.MkdirAll(filepath.Dir(ws), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ws, []byte("dedup-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	hash, size, err := s.PutFile(ws)
	if err != nil || size != int64(len("dedup-payload")) {
		t.Fatalf("PutFile: hash=%s size=%d err=%v", hash, size, err)
	}
	cachePath, ok, err := s.Lookup(hash)
	if err != nil || !ok {
		t.Fatalf("Lookup: ok=%v err=%v", ok, err)
	}
	wsInfo, _ := os.Stat(ws)
	cacheInfo, _ := os.Stat(cachePath)
	if !os.SameFile(wsInfo, cacheInfo) {
		t.Fatal("PutFile in hardlink mode must link without duplicating data")
	}
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache mode = %o, want 0444", cacheInfo.Mode().Perm())
	}

	// A second separate file with identical bytes is deduplicated onto the cache inode.
	ws2 := filepath.Join(base, "ws", "data2.bin")
	if err := os.WriteFile(ws2, []byte("dedup-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PutFile(ws2); err != nil {
		t.Fatalf("PutFile duplicate: %v", err)
	}
	ws2Info, _ := os.Stat(ws2)
	if !os.SameFile(ws2Info, cacheInfo) {
		t.Fatal("PutFile must deduplicate identical workspace file onto existing cache object")
	}
}

func TestSetType(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	if got := s.TypeString(); got != "reflink,hardlink,copy" {
		t.Fatalf("default TypeString = %q, want reflink,hardlink,copy", got)
	}
	s.SetType("copy")
	if got := s.TypeString(); got != "copy" {
		t.Fatalf("TypeString(copy) = %q, want copy", got)
	}
	s.SetType("reflink,copy")
	if got := s.TypeString(); got != "reflink,copy" {
		t.Fatalf("TypeString(reflink,copy) = %q, want reflink,copy", got)
	}
	s.SetType("hardlink,copy")
	if got := s.TypeString(); got != "hardlink,copy" {
		t.Fatalf("TypeString(hardlink,copy) = %q, want hardlink,copy", got)
	}
	s.SetType("")
	if got := s.TypeString(); got != "reflink,hardlink,copy" {
		t.Fatalf("empty SetType = %q, want default reflink,hardlink,copy", got)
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
