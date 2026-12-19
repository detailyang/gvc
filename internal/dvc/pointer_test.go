package dvc

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEncodeDirManifestMatchesRealDVC3 verifies bit-for-bit MD5 compatibility
// with an actual .dir object produced by DVC 3.67.1.
func TestEncodeDirManifestMatchesRealDVC3(t *testing.T) {
	entries := []DirEntry{
		{MD5: "44e8a855bb2b246c57905e0391935141", RelPath: "video/2026-11-21-bilibili-bv1qa3u6hexk.mp4"},
		{MD5: "d0bbd57123d0be3bea0155871b02b542", RelPath: "video/2026-11-21-bilibili-bv12bst6weyw.mp4"},
	}
	raw, hash, err := EncodeDirManifest(entries)
	if err != nil {
		t.Fatalf("EncodeDirManifest: %v", err)
	}
	const wantHash = "0482c3834bea4ae47ed23941e93787fe.dir"
	if hash != wantHash {
		t.Fatalf("dir hash mismatch:\n got:  %s\n want: %s\n raw:  %s", hash, wantHash, string(raw))
	}
	if len(raw) != 204 {
		t.Fatalf("expected 204 bytes, got %d", len(raw))
	}
}

func TestPointerRoundTrip(t *testing.T) {
	src := `outs:
- md5: 693ea35ee1b959b5f7e260d593e12fbf.dir
  size: 36219275
  nfiles: 5
  hash: md5
  path: release
`
	pf, err := ParsePointer([]byte(src))
	if err != nil {
		t.Fatalf("ParsePointer: %v", err)
	}
	if len(pf.Outs) != 1 || !pf.Outs[0].IsDir() || pf.Outs[0].NFiles != 5 || pf.Outs[0].Path != "release" {
		t.Fatalf("unexpected parsed pointer: %+v", pf)
	}
	out, err := MarshalPointer(pf)
	if err != nil {
		t.Fatalf("MarshalPointer: %v", err)
	}
	pf2, err := ParsePointer(out)
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if pf2.Outs[0].MD5 != pf.Outs[0].MD5 || pf2.Outs[0].Size != pf.Outs[0].Size {
		t.Fatalf("round-trip mismatch: %+v vs %+v", pf, pf2)
	}
}

func TestLoadConfigMergesDVCAndLocal(t *testing.T) {
	dir := t.TempDir()
	dvcDir := filepath.Join(dir, ".dvc")
	if err := os.MkdirAll(dvcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	baseCfg := `[core]
    remote = assets
['remote "assets"']
    url = gdrive://1a2b3c4d5e6f
    credential_helper = my-cred-helper
`
	localCfg := `['remote "assets"']
    profile = demo-profile
    proxy = http://127.0.0.1:7890
`
	if err := os.WriteFile(filepath.Join(dvcDir, "config"), []byte(baseCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dvcDir, "config.local"), []byte(localCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	rc, err := cfg.DefaultRemote("")
	if err != nil {
		t.Fatalf("DefaultRemote: %v", err)
	}
	if rc.URL != "gdrive://1a2b3c4d5e6f" {
		t.Fatalf("unexpected url: %s", rc.URL)
	}
	if rc.Profile != "demo-profile" || rc.CredentialHelper != "my-cred-helper" || rc.Proxy != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected merged remote config: %+v", rc)
	}
}

func TestNormalizeRemoteURL(t *testing.T) {
	cases := map[string]string{
		"https://drive.google.com/drive/folders/1a2b3c4d5e6f":                "gdrive://1a2b3c4d5e6f",
		"https://drive.google.com/drive/u/0/folders/1a2b3c4d5e6f?usp=shared": "gdrive://1a2b3c4d5e6f",
		"gdrive://1a2b3c4d5e6f/sub":                                          "gdrive://1a2b3c4d5e6f/sub",
		"s3://my-bucket/assets":                                              "s3://my-bucket/assets",
	}
	for in, want := range cases {
		if got := NormalizeRemoteURL(in); got != want {
			t.Errorf("NormalizeRemoteURL(%q) = %q, want %q", in, got, want)
		}
	}
}
