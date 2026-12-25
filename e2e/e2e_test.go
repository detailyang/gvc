// Package e2e exercises the gvc CLI end-to-end: it builds the real binary and
// drives it through local and S3 remotes, covering round-trips, integrity
// checks, gc, path containment, and flag placement.
package e2e

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var gvcBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "gvc-e2e-bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdtemp: %v\n", err)
		os.Exit(1)
	}
	gvcBin = filepath.Join(dir, "gvc")
	build := exec.Command("go", "build", "-o", gvcBin, "./cmd/gvc")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build gvc: %v\n%s\n", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type cmdResult struct {
	stdout string
	stderr string
	err    error
}

func hermeticEnv(overrides []string) []string {
	dropExact := map[string]bool{
		"GVC_CACHE_TYPE": true, "GVC_CACHE_DIR": true,
		"GVC_PROXY":  true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true,
		"CI": true, "GITHUB_ACTIONS": true, "GITLAB_CI": true,
		"BUILDKITE": true, "JENKINS_URL": true, "CIRCLECI": true,
	}
	overrideKeys := make(map[string]bool, len(overrides))
	for _, kv := range overrides {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			overrideKeys[kv[:i]] = true
		}
	}
	var env []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if dropExact[name] || overrideKeys[name] || strings.HasPrefix(name, "AWS_") || strings.HasPrefix(name, "GVC_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, overrides...)
}

func runGVC(t *testing.T, dir string, env []string, args ...string) cmdResult {
	t.Helper()
	return runCommand(t, dir, env, nil, args...)
}

func runGVCIn(t *testing.T, dir string, env []string, stdin string, args ...string) cmdResult {
	t.Helper()
	return runCommand(t, dir, env, strings.NewReader(stdin), args...)
}

func runCommand(t *testing.T, dir string, env []string, stdin io.Reader, args ...string) cmdResult {
	t.Helper()
	cmd := exec.Command(gvcBin, args...)
	cmd.Dir = dir
	cmd.Env = hermeticEnv(env)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return cmdResult{stdout: out.String(), stderr: errb.String(), err: err}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func mustOK(t *testing.T, res cmdResult, what string) cmdResult {
	t.Helper()
	if res.err != nil {
		t.Fatalf("%s failed: %v\nstdout: %s\nstderr: %s", what, res.err, res.stdout, res.stderr)
	}
	return res
}

func mustFail(t *testing.T, res cmdResult, what, wantSubstr string) {
	t.Helper()
	if res.err == nil {
		t.Fatalf("%s unexpectedly succeeded\nstdout: %s\nstderr: %s", what, res.stdout, res.stderr)
	}
	if wantSubstr != "" {
		combined := res.stdout + res.stderr
		if !strings.Contains(combined, wantSubstr) {
			t.Fatalf("%s: output missing %q\nstdout: %s\nstderr: %s", what, wantSubstr, res.stdout, res.stderr)
		}
	}
}

func mustContain(t *testing.T, haystack, needle, what string) {
	t.Helper()
	if !strings.Contains(haystack, needle) {
		t.Fatalf("%s: missing %q in:\n%s", what, needle, haystack)
	}
}

func md5Bytes(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

func md5File(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return md5Bytes(data)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFileMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Make existing read-only (0444) cache files writable before overwriting on non-root runners.
	_ = os.Chmod(path, 0o644)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// listFiles returns sorted slash-separated paths of regular files under base.
func listFiles(t *testing.T, base string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func cacheObjectPath(repo, hash string) string {
	return filepath.Join(repo, ".gvc", "cache", "files", "md5", hash[:2], hash[2:])
}

// --- local remote: full data lifecycle ---

func TestE2ELocalRemoteFullCycle(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote-store")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	alpha := []byte("alpha-payload\n")
	bin := make([]byte, 128*1024)
	for i := range bin {
		bin[i] = byte(i*31 + i/251)
	}
	writeFile(t, filepath.Join(repo, "data", "a.txt"), alpha)
	writeFile(t, filepath.Join(repo, "data", "sub", "b.bin"), bin)
	// VCS/GVC metadata inside the added directory must be skipped.
	writeFile(t, filepath.Join(repo, "data", ".git", "HEAD"), []byte("ref: refs/heads/main\n"))
	writeFile(t, filepath.Join(repo, "data", ".gvc", "config"), []byte("[core]\n"))

	// init with a flag after the positional remote path.
	mustOK(t, runGVC(t, repo, nil, "init", remoteDir, "--name", "store"), "init local remote")
	cfgRaw, err := os.ReadFile(filepath.Join(repo, ".gvc", "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgRaw)
	for _, want := range []string{"[core]", "remote = store", `['remote "store"']`, "url = " + remoteDir} {
		mustContain(t, cfg, want, ".gvc/config")
	}

	// add with flags after positional args.
	addRes := mustOK(t, runGVC(t, repo, nil, "add", "data", "-j", "2"), "add")
	mustContain(t, addRes.stdout, "added data.gvc", "add output")

	ptrRaw, err := os.ReadFile(filepath.Join(repo, "data.gvc"))
	if err != nil {
		t.Fatal(err)
	}
	ptr := string(ptrRaw)
	for _, want := range []string{"md5: ", ".dir", "nfiles: 2", "hash: md5", "path: data"} {
		mustContain(t, ptr, want, "data.gvc pointer")
	}
	giRaw, err := os.ReadFile(filepath.Join(repo, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(giRaw)); got != "/data" {
		t.Fatalf(".gitignore = %q, want /data", got)
	}

	cacheFiles := listFiles(t, filepath.Join(repo, ".gvc", "cache", "files", "md5"))
	if len(cacheFiles) != 3 {
		t.Fatalf("cache has %d objects, want 3 (2 files + manifest): %v", len(cacheFiles), cacheFiles)
	}
	for _, rel := range cacheFiles {
		st, err := os.Stat(filepath.Join(repo, ".gvc", "cache", "files", "md5", rel))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o444 {
			t.Fatalf("cache object %s mode = %o, want 0444", rel, st.Mode().Perm())
		}
	}

	// status / fsck on a healthy repo.
	statusRes := mustOK(t, runGVC(t, repo, nil, "status", "data.gvc"), "status")
	mustContain(t, statusRes.stdout, "cache=true", "status output")
	fsckRes := mustOK(t, runGVC(t, repo, nil, "fsck"), "fsck")
	mustContain(t, fsckRes.stdout, "OK: 3 object(s) checked", "fsck output")

	// push with a flag after the target.
	pushRes := mustOK(t, runGVC(t, repo, nil, "push", "data.gvc", "-j", "2"), "push")
	mustContain(t, pushRes.stdout, "3 object(s) pushed, 0 already", "push output")

	remoteFiles := listFiles(t, filepath.Join(remoteDir, "files", "md5"))
	if len(remoteFiles) != 3 {
		t.Fatalf("remote has %d objects, want 3: %v", len(remoteFiles), remoteFiles)
	}
	for _, rel := range remoteFiles {
		// relative to files/md5: "<2-hex>/<30-hex>[.dir]"
		parts := strings.Split(rel, "/")
		if len(parts) != 2 || len(parts[0]) != 2 {
			t.Fatalf("remote object %q not in files/md5/<2>/<30>[.dir] layout", rel)
		}
		base := strings.TrimSuffix(parts[1], ".dir")
		if len(base) != 30 {
			t.Fatalf("remote object %q has bad hash length", rel)
		}
		st, err := os.Stat(filepath.Join(remoteDir, "files", "md5", rel))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o444 {
			t.Fatalf("remote object %s mode = %o, want 0444", rel, st.Mode().Perm())
		}
	}

	// Fresh workspace: checkout must copy (not hardlink), verify, and restore.
	if err := os.RemoveAll(filepath.Join(repo, "data")); err != nil {
		t.Fatal(err)
	}
	co := mustOK(t, runGVC(t, repo, nil, "checkout"), "checkout")
	mustContain(t, co.stdout, "2 file(s) checked out", "checkout output")
	if got := md5File(t, filepath.Join(repo, "data", "a.txt")); got != md5Bytes(alpha) {
		t.Fatalf("restored a.txt md5 = %s", got)
	}
	if got := md5File(t, filepath.Join(repo, "data", "sub", "b.bin")); got != md5Bytes(bin) {
		t.Fatalf("restored b.bin md5 = %s", got)
	}
	wsPath := filepath.Join(repo, "data", "a.txt")
	cachePath := cacheObjectPath(repo, md5Bytes(alpha))
	wsInfo, err := os.Stat(wsPath)
	if err != nil {
		t.Fatal(err)
	}
	cacheInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache object mode = %o, want 0444", cacheInfo.Mode().Perm())
	}
	if os.SameFile(wsInfo, cacheInfo) && wsInfo.Mode().Perm() != 0o444 {
		t.Fatalf("hardlinked workspace file mode = %o, want 0444", wsInfo.Mode().Perm())
	}

	// Replacing the workspace file (atomic unlink+write) must not corrupt the cache.
	if err := os.Remove(wsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsPath, []byte("dirty-edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "fsck"), "fsck after workspace edit")
	// checkout re-materializes the clean copy over the dirty workspace file.
	mustOK(t, runGVC(t, repo, nil, "checkout"), "checkout after dirty edit")
	if got := md5File(t, wsPath); got != md5Bytes(alpha) {
		t.Fatalf("checkout did not restore clean a.txt: %s", got)
	}

	// Brand-new machine: wipe cache and workspace, pull everything from remote.
	if err := os.RemoveAll(filepath.Join(repo, ".gvc", "cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(repo, "data")); err != nil {
		t.Fatal(err)
	}
	pullRes := mustOK(t, runGVC(t, repo, nil, "pull", "data.gvc"), "pull")
	mustContain(t, pullRes.stdout, "3 object(s) fetched, 2 file(s) checked out", "pull output")
	if got := md5File(t, wsPath); got != md5Bytes(alpha) {
		t.Fatalf("pulled a.txt md5 = %s", got)
	}
	if got := md5File(t, filepath.Join(repo, "data", "sub", "b.bin")); got != md5Bytes(bin) {
		t.Fatalf("pulled b.bin md5 = %s", got)
	}

	// Cloud status / fsck with flags after targets.
	stCloud := mustOK(t, runGVC(t, repo, nil, "status", "data.gvc", "--cloud"), "status --cloud")
	mustContain(t, stCloud.stdout, "cache=true", "status --cloud")
	mustContain(t, stCloud.stdout, "remote=true", "status --cloud")
	fsckCloud := mustOK(t, runGVC(t, repo, nil, "fsck", "--cloud"), "fsck --cloud")
	mustContain(t, fsckCloud.stdout, "OK: 3 object(s) checked", "fsck --cloud")

	// gc: plant an unreferenced object, dry-run, then collect it.
	orphan := []byte("orphan garbage bytes")
	orphanHash := md5Bytes(orphan)
	orphanPath := cacheObjectPath(repo, orphanHash)
	writeFileMode(t, orphanPath, orphan, 0o444)
	gcDry := mustOK(t, runGVC(t, repo, nil, "gc", "--dry"), "gc --dry")
	mustContain(t, gcDry.stdout, "would remove 1 object(s)", "gc --dry")
	mustContain(t, gcDry.stdout, orphanHash, "gc --dry list")
	if _, err := os.Stat(orphanPath); err != nil {
		t.Fatalf("gc --dry must not delete: %v", err)
	}
	gcRes := mustOK(t, runGVC(t, repo, nil, "gc"), "gc")
	mustContain(t, gcRes.stdout, "removed 1 object(s)", "gc")
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan survived gc: %v", err)
	}
	mustOK(t, runGVC(t, repo, nil, "fsck"), "fsck after gc")

	// Delete a member object from the remote: status --cloud and fsck --cloud
	// must report it, and push must repair it.
	alphaHash := md5Bytes(alpha)
	remoteVictim := filepath.Join(remoteDir, "files", "md5", alphaHash[:2], alphaHash[2:])
	if err := os.Remove(remoteVictim); err != nil {
		t.Fatal(err)
	}
	stMissing := mustOK(t, runGVC(t, repo, nil, "status", "data.gvc", "--cloud"), "status --cloud missing")
	mustContain(t, stMissing.stdout, "remote=false", "status --cloud missing")
	mustContain(t, stMissing.stdout, "missing_remote=1", "status --cloud missing")
	mustFail(t, runGVC(t, repo, nil, "fsck", "--cloud"), "fsck --cloud missing", "FAILED")
	repair := mustOK(t, runGVC(t, repo, nil, "push"), "push repair")
	mustContain(t, repair.stdout, "1 object(s) pushed", "push repair")
	mustOK(t, runGVC(t, repo, nil, "fsck", "--cloud"), "fsck --cloud repaired")

	// Corrupt a local cache object: fsck and push must fail, pull must heal.
	writeFileMode(t, cachePath, []byte("corrupted locally"), 0o444)
	fsckBad := runGVC(t, repo, nil, "fsck")
	mustFail(t, fsckBad, "fsck corrupt", "FAILED")
	mustContain(t, fsckBad.stdout, "corrupt-local", "fsck corrupt")
	mustContain(t, fsckBad.stdout, alphaHash, "fsck corrupt")
	mustFail(t, runGVC(t, repo, nil, "push"), "push corrupt", "corrupt")
	heal := mustOK(t, runGVC(t, repo, nil, "pull"), "pull heal")
	mustContain(t, heal.stdout, "1 object(s) fetched", "pull heal")
	mustOK(t, runGVC(t, repo, nil, "fsck", "--cloud"), "fsck after heal")

	// remote add -d with a local path, stored in config.local (flags first).
	backupDir := filepath.Join(root, "backup-store")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "remote", "add", "-d", "--local", "backup", backupDir), "remote add")
	localCfg, err := os.ReadFile(filepath.Join(repo, ".gvc", "config.local"))
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, string(localCfg), `['remote "backup"']`, "config.local")
	mustContain(t, string(localCfg), "url = "+backupDir, "config.local")
	listRes := mustOK(t, runGVC(t, repo, nil, "remote", "list"), "remote list")
	mustContain(t, listRes.stdout, "* backup", "remote list")
	mustContain(t, listRes.stdout, "  store", "remote list")
}

// --- flags after positionals work for every command shape ---

func TestE2EFlagPlacement(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "data", "a.txt"), []byte("flag placement"))

	// --name after the remote URL.
	mustOK(t, runGVC(t, repo, nil, "init", "s3://bucket/prefix", "--name", "primary", "--endpoint-url", "http://127.0.0.1:1", "--region", "eu-west-1"), "init flags after positional")
	cfgRaw, err := os.ReadFile(filepath.Join(repo, ".gvc", "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgRaw)
	for _, want := range []string{`['remote "primary"']`, "url = s3://bucket/prefix", "endpointurl = http://127.0.0.1:1", "region = eu-west-1"} {
		mustContain(t, cfg, want, ".gvc/config")
	}

	// config file can be pointed to local remote too; verify init rejects junk.
	mustFail(t, runGVC(t, repo, nil, "init", "https://example.com/not-a-drive-link"), "init rejects junk", "unsupported remote URL")

	// add target then flag.
	writeFile(t, filepath.Join(repo, "other", "b.txt"), []byte("other"))
	mustOK(t, runGVC(t, repo, nil, "add", "other", "-q"), "add target then -q")
	if _, err := os.Stat(filepath.Join(repo, "other.gvc")); err != nil {
		t.Fatalf("other.gvc not written: %v", err)
	}

	// status target then flag (--cloud requires a working remote, so just
	// check that local status parses the trailing -q).
	mustOK(t, runGVC(t, repo, nil, "status", "other.gvc", "-q"), "status target then -q")
	_ = remoteDir
}

// --- add guards ---

func TestE2EAddGuards(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "init"), "init")
	writeFile(t, filepath.Join(repo, "data", "a.txt"), []byte("hello"))
	writeFile(t, filepath.Join(repo, "data", ".git", "HEAD"), []byte("ref\n"))
	writeFile(t, filepath.Join(repo, "data", ".gvc", "config"), []byte("[core]\n"))

	res := runGVC(t, repo, nil, "add", ".")
	mustFail(t, res, "add .", "repository root")
	sibling := filepath.Join(filepath.Dir(repo), filepath.Base(repo)+".gvc")
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("add . wrote pointer outside repo: %s", sibling)
	}

	outside := filepath.Join(root, "outside")
	writeFile(t, filepath.Join(outside, "x.txt"), []byte("x"))
	mustFail(t, runGVC(t, repo, nil, "add", outside), "add outside", "outside")

	mustFail(t, runGVC(t, repo, nil, "add", filepath.Join(repo, ".gvc", "config")), "add .gvc metadata", "metadata")

	// Adding a subtree that contains .git/.gvc only records the real file.
	addRes := mustOK(t, runGVC(t, repo, nil, "add", "data"), "add data")
	mustContain(t, addRes.stdout, "added data.gvc", "add data")
	ptrRaw, err := os.ReadFile(filepath.Join(repo, "data.gvc"))
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, string(ptrRaw), "nfiles: 1", "data.gvc nfiles")
}

// --- untrusted pointers must not escape the workspace ---

func TestE2ECheckoutRejectsEscapingPaths(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "init"), "init")

	payload := []byte("payload")
	hash := md5Bytes(payload)
	writeFileMode(t, cacheObjectPath(repo, hash), payload, 0o444)

	// Relative path escaping via pointer `path`.
	writeFile(t, filepath.Join(repo, "evil.gvc"), []byte(
		"outs:\n- md5: "+hash+"\n  size: 7\n  hash: md5\n  path: ../escaped-e2e.txt\n"))
	escaped := filepath.Join(root, "escaped-e2e.txt")
	mustFail(t, runGVC(t, repo, nil, "checkout", "evil.gvc"), "checkout escaping pointer", "refusing")
	if _, err := os.Stat(escaped); !os.IsNotExist(err) {
		t.Fatalf("checkout wrote outside repo: %s", escaped)
	}

	// Absolute path in pointer.
	absTarget := filepath.Join(root, "abs-escape-e2e.txt")
	writeFile(t, filepath.Join(repo, "evil-abs.gvc"), []byte(
		"outs:\n- md5: "+hash+"\n  size: 7\n  hash: md5\n  path: "+absTarget+"\n"))
	mustFail(t, runGVC(t, repo, nil, "checkout", "evil-abs.gvc"), "checkout absolute pointer", "absolute")
	if _, err := os.Stat(absTarget); !os.IsNotExist(err) {
		t.Fatalf("checkout wrote to absolute path: %s", absTarget)
	}

	// Escaping relpath inside a .dir manifest.
	manifest := []byte(`[{"md5": "` + hash + `", "relpath": "../escaped-member-e2e.txt"}]`)
	dirHash := md5Bytes(manifest) + ".dir"
	writeFileMode(t, cacheObjectPath(repo, dirHash), manifest, 0o444)
	writeFile(t, filepath.Join(repo, "evil-dir.gvc"), []byte(
		"outs:\n- md5: "+dirHash+"\n  size: 7\n  nfiles: 1\n  hash: md5\n  path: assets\n"))
	escapedMember := filepath.Join(root, "escaped-member-e2e.txt")
	mustFail(t, runGVC(t, repo, nil, "checkout", "evil-dir.gvc"), "checkout escaping manifest", "refusing")
	if _, err := os.Stat(escapedMember); !os.IsNotExist(err) {
		t.Fatalf("checkout wrote escaping manifest member: %s", escapedMember)
	}
}

// --- hardlink checkout is opt-in ---

func TestE2EHardlinkOptIn(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("hardlink-me")
	writeFile(t, filepath.Join(repo, "data", "a.txt"), payload)
	mustOK(t, runGVC(t, repo, nil, "init", remoteDir), "init")
	mustOK(t, runGVC(t, repo, nil, "add", "data"), "add")

	ws := filepath.Join(repo, "data", "a.txt")
	cachePath := cacheObjectPath(repo, md5Bytes(payload))

	// Default: reflink -> read-only hardlink -> copy (cache stays 0444).
	if err := os.RemoveAll(filepath.Join(repo, "data")); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "checkout"), "checkout default")
	wsInfo, err := os.Stat(ws)
	if err != nil {
		t.Fatal(err)
	}
	cacheInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if cacheInfo.Mode().Perm() != 0o444 {
		t.Fatalf("cache mode = %o, want 0444", cacheInfo.Mode().Perm())
	}
	if os.SameFile(wsInfo, cacheInfo) && wsInfo.Mode().Perm() != 0o444 {
		t.Fatalf("hardlink workspace file mode = %o, want 0444", wsInfo.Mode().Perm())
	}

	// Explicit copy mode via GVC_CACHE_TYPE=copy.
	if err := os.RemoveAll(filepath.Join(repo, "data")); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, []string{"GVC_CACHE_TYPE=copy"}, "checkout"), "checkout copy")
	wsInfo, err = os.Stat(ws)
	if err != nil {
		t.Fatal(err)
	}
	cacheInfo, err = os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(wsInfo, cacheInfo) {
		t.Fatal("copy mode must not share the cache inode")
	}
	if wsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("copy workspace file mode = %o, want 0644", wsInfo.Mode().Perm())
	}
}

// --- S3 remote against a local S3-compatible server ---

type s3Stub struct {
	mu           sync.Mutex
	objects      map[string][]byte
	uploads      map[string]map[int][]byte
	uploadKeys   map[string]string
	seq          int
	multipartPut int
}

func newS3Stub() *s3Stub {
	return &s3Stub{
		objects:    make(map[string][]byte),
		uploads:    make(map[string]map[int][]byte),
		uploadKeys: make(map[string]string),
	}
}

func (s *s3Stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		http.Error(w, "missing sigv4", http.StatusForbidden)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	slash := strings.IndexByte(path, '/')
	key := ""
	if slash >= 0 {
		key = path[slash+1:]
	}
	q := r.URL.Query()

	switch {
	case r.Method == http.MethodGet && q.Get("list-type") == "2":
		prefix := q.Get("prefix")
		s.mu.Lock()
		var keys []string
		for k := range s.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
		for _, k := range keys {
			b.WriteString("<Contents><Key>" + k + "</Key></Contents>")
		}
		b.WriteString("</ListBucketResult>")
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(b.String()))

	case r.Method == http.MethodPost && q.Has("uploads"):
		s.mu.Lock()
		s.seq++
		id := "up-" + strconv.Itoa(s.seq)
		s.uploads[id] = make(map[int][]byte)
		s.uploadKeys[id] = key
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0"?><InitiateMultipartUploadResult><Bucket>mybucket</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, key, id)

	case r.Method == http.MethodPut && q.Has("uploadId"):
		id := q.Get("uploadId")
		n, _ := strconv.Atoi(q.Get("partNumber"))
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		_, ok := s.uploads[id]
		if ok {
			s.uploads[id][n] = body
		}
		s.mu.Unlock()
		if !ok {
			http.Error(w, "no such upload", http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", `"`+md5Bytes(body)+`"`)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && q.Has("uploadId"):
		id := q.Get("uploadId")
		s.mu.Lock()
		parts, ok := s.uploads[id]
		k := s.uploadKeys[id]
		if ok {
			nums := make([]int, 0, len(parts))
			for n := range parts {
				nums = append(nums, n)
			}
			sort.Ints(nums)
			var combined []byte
			for _, n := range nums {
				combined = append(combined, parts[n]...)
			}
			s.objects[k] = combined
			delete(s.uploads, id)
			delete(s.uploadKeys, id)
			s.multipartPut++
		}
		s.mu.Unlock()
		if !ok {
			http.Error(w, "no such upload", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<?xml version="1.0"?><CompleteMultipartUploadResult><Key>%s</Key><ETag>"etag"</ETag></CompleteMultipartUploadResult>`, k)

	case r.Method == http.MethodDelete && q.Has("uploadId"):
		s.mu.Lock()
		delete(s.uploads, q.Get("uploadId"))
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.objects[key] = body
		s.mu.Unlock()
		w.Header().Set("ETag", `"`+md5Bytes(body)+`"`)
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodHead:
		s.mu.Lock()
		data, ok := s.objects[key]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodGet:
		s.mu.Lock()
		data, ok := s.objects[key]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)

	default:
		http.Error(w, "unsupported", http.StatusNotImplemented)
	}
}

func TestE2ES3RemoteRoundTrip(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := newS3Stub()
	srv := httptest.NewServer(stub)
	defer srv.Close()
	s3Env := []string{"AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test"}

	small := []byte("hello s3 remote")
	big := bytes.Repeat([]byte("0123456789abcdef"), 17*1024*1024/16) // >16 MiB -> multipart
	writeFile(t, filepath.Join(repo, "data", "small.txt"), small)
	writeFile(t, filepath.Join(repo, "data", "big.bin"), big)

	// Regression: endpoint flags AFTER the positional s3 URL must be honoured
	// (previously silently dropped and requests went to real AWS).
	mustOK(t, runGVC(t, repo, s3Env, "init", "s3://mybucket/prefix",
		"--endpoint-url", srv.URL, "--region", "us-east-1", "--name", "origin"), "init s3")
	cfgRaw, err := os.ReadFile(filepath.Join(repo, ".gvc", "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(cfgRaw)
	for _, want := range []string{
		"url = s3://mybucket/prefix",
		"endpointurl = " + srv.URL,
		"region = us-east-1",
	} {
		mustContain(t, cfg, want, ".gvc/config")
	}

	mustOK(t, runGVC(t, repo, s3Env, "add", "data"), "add s3")
	pushRes := mustOK(t, runGVC(t, repo, s3Env, "push", "data.gvc", "-j", "2"), "push s3")
	mustContain(t, pushRes.stdout, "3 object(s) pushed", "push s3")

	stub.mu.Lock()
	objCount := len(stub.objects)
	mpCount := stub.multipartPut
	var keys []string
	for k := range stub.objects {
		keys = append(keys, k)
	}
	stub.mu.Unlock()
	if objCount != 3 {
		t.Fatalf("remote has %d objects, want 3: %v", objCount, keys)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "prefix/files/md5/") {
			t.Fatalf("unexpected remote key %q (want prefix/files/md5/...)", k)
		}
	}
	if mpCount == 0 {
		t.Fatal("17 MiB object did not exercise the multipart upload path")
	}

	// check / list-url against the stub.
	checkRes := mustOK(t, runGVC(t, repo, s3Env, "check"), "check s3")
	mustContain(t, checkRes.stdout, "OK: s3://mybucket/prefix", "check s3")
	listRes := mustOK(t, runGVC(t, repo, s3Env, "list-url"), "list-url s3")
	mustContain(t, listRes.stdout, "prefix/files/md5/", "list-url s3")

	// Wipe local state and pull everything back.
	if err := os.RemoveAll(filepath.Join(repo, ".gvc", "cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(repo, "data")); err != nil {
		t.Fatal(err)
	}
	pullRes := mustOK(t, runGVC(t, repo, s3Env, "pull", "data.gvc"), "pull s3")
	mustContain(t, pullRes.stdout, "3 object(s) fetched, 2 file(s) checked out", "pull s3")
	if got := md5File(t, filepath.Join(repo, "data", "small.txt")); got != md5Bytes(small) {
		t.Fatalf("small.txt md5 = %s", got)
	}
	if got := md5File(t, filepath.Join(repo, "data", "big.bin")); got != md5Bytes(big) {
		t.Fatalf("big.bin md5 = %s", got)
	}
	mustOK(t, runGVC(t, repo, s3Env, "fsck", "--cloud"), "fsck --cloud s3")
}

func TestE2EInteractiveInitPicksProvider(t *testing.T) {
	root := t.TempDir()

	// 1) menu -> Google Drive (folder link with query string, custom remote name).
	gd := filepath.Join(root, "gd")
	if err := os.MkdirAll(gd, 0o755); err != nil {
		t.Fatal(err)
	}
	res := mustOK(t, runGVCIn(t, gd, nil,
		"1\nhttps://drive.google.com/drive/folders/FOLDER123?usp=sharing\nassets\n",
		"init", "-i"), "init -i gdrive")
	mustContain(t, res.stdout, "Select storage provider", "init menu")
	mustContain(t, res.stdout, "Next: gvc auth login gdrive", "init gdrive hint")
	cfg := readFileString(t, filepath.Join(gd, ".gvc", "config"))
	for _, want := range []string{"remote = assets", `['remote "assets"']`, "url = gdrive://FOLDER123"} {
		mustContain(t, cfg, want, "gdrive config")
	}

	// 2) --provider s3 skips the menu; endpoint/region answered at the prompt.
	s3repo := filepath.Join(root, "s3")
	if err := os.MkdirAll(s3repo, 0o755); err != nil {
		t.Fatal(err)
	}
	res = mustOK(t, runGVCIn(t, s3repo, nil,
		"s3://mybucket/assets\nhttps://acct.r2.cloudflarestorage.com\nauto\nr2\n",
		"init", "--provider", "s3"), "init --provider s3")
	if strings.Contains(res.stdout, "Select storage provider") {
		t.Fatalf("--provider s3 must skip the provider menu, got:\n%s", res.stdout)
	}
	cfg = readFileString(t, filepath.Join(s3repo, ".gvc", "config"))
	for _, want := range []string{
		"remote = r2",
		"url = s3://mybucket/assets",
		"endpointurl = https://acct.r2.cloudflarestorage.com",
		"region = auto",
	} {
		mustContain(t, cfg, want, "s3 config")
	}

	// 3) --provider local; a plain relative name becomes ./name.
	loc := filepath.Join(root, "local")
	if err := os.MkdirAll(loc, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVCIn(t, loc, nil, "store\nnas\n", "init", "--provider", "local"), "init --provider local")
	cfg = readFileString(t, filepath.Join(loc, ".gvc", "config"))
	for _, want := range []string{"remote = nas", "url = ./store"} {
		mustContain(t, cfg, want, "local config")
	}

	// 4) --provider gdrive with a bare folder ID and default remote name.
	gid := filepath.Join(root, "gid")
	if err := os.MkdirAll(gid, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVCIn(t, gid, nil, "FOLDER999\n\n", "init", "--provider", "gdrive"), "init --provider gdrive")
	cfg = readFileString(t, filepath.Join(gid, ".gvc", "config"))
	for _, want := range []string{"remote = origin", "url = gdrive://FOLDER999"} {
		mustContain(t, cfg, want, "gdrive bare id config")
	}

	// 5) menu option 4 skips remote setup entirely.
	skip := filepath.Join(root, "skip")
	if err := os.MkdirAll(skip, 0o755); err != nil {
		t.Fatal(err)
	}
	res = mustOK(t, runGVCIn(t, skip, nil, "4\n", "init", "-i"), "init -i skip")
	mustContain(t, res.stdout, "Initialized gvc repository", "init skip output")
	cfg = readFileString(t, filepath.Join(skip, ".gvc", "config"))
	if strings.Contains(cfg, "remote") {
		t.Fatalf("skip must not write a remote, config:\n%s", cfg)
	}

	// 6) unknown provider fails fast.
	bad := filepath.Join(root, "bad")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	mustFail(t, runGVCIn(t, bad, nil, "9\n", "init", "-i"), "init unknown provider", "unknown provider")
}

func TestE2ESealWithoutRemotePointsToInit(t *testing.T) {
	repo := t.TempDir()
	mustOK(t, runGVC(t, repo, nil, "init"), "bare init")
	creds := filepath.Join(repo, "creds.json")
	writeFile(t, creds, []byte(`{"client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`))
	res := runGVC(t, repo, nil, "auth", "seal", "--from-file", creds)
	mustFail(t, res, "auth seal without remote", "no default remote configured")
	mustContain(t, res.stdout+res.stderr, "gvc init", "auth seal without remote hint")
}

func TestE2ESealUnlockExportGrantAndCIFlow(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	homeA := filepath.Join(root, "home-a")
	homeB := filepath.Join(root, "home-b")
	homeCI := filepath.Join(root, "home-ci")
	for _, d := range []string{repo, homeA, homeB, homeCI} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	stub := newS3Stub()
	srv := httptest.NewServer(stub)
	defer srv.Close()

	credsFile := filepath.Join(root, "s3-creds.json")
	writeFile(t, credsFile, []byte(fmt.Sprintf(`{
  "access_key_id": "SEAL_AK",
  "secret_access_key": "SEAL_SK",
  "endpoint_url": %q,
  "region": "us-east-1"
}`, srv.URL)))

	payload := []byte("sealed-credentials-roundtrip-bytes")
	writeFile(t, filepath.Join(repo, "model.bin"), payload)

	// Machine A: init + seal with password (auto-caches key in homeA).
	envA := []string{"HOME=" + homeA}
	mustOK(t, runGVC(t, repo, envA, "init", "s3://sealed-bucket/assets", "--endpoint-url", srv.URL, "--region", "us-east-1"), "init")
	sealRes := mustOK(t, runGVC(t, repo, envA, "auth", "seal", "--from-file", credsFile, "--password", "team-secret-2026"), "auth seal")
	mustContain(t, sealRes.stdout, ".gvc/credentials.enc", "seal output")
	mustContain(t, sealRes.stdout, "Cached unlock key locally", "seal caches key")

	// Machine A: push works immediately with zero AWS_* env vars (unlocked from homeA cache).
	mustOK(t, runGVC(t, repo, envA, "add", "model.bin"), "add")
	pushRes := mustOK(t, runGVC(t, repo, envA, "push", "model.bin.gvc"), "push via sealed creds")
	mustContain(t, pushRes.stdout, "1 object(s) pushed", "push via sealed creds")

	// Machine A: export one-liner and raw password.
	expRes := mustOK(t, runGVC(t, repo, envA, "auth", "export"), "auth export")
	mustContain(t, expRes.stdout, "gvc auth unlock --key 'team-secret-2026'", "export unlock cmd")
	mustContain(t, expRes.stdout, "GVC_PASSWORD='team-secret-2026'", "export CI env")
	expRaw := mustOK(t, runGVC(t, repo, envA, "auth", "export", "--raw"), "auth export --raw")
	if strings.TrimSpace(expRaw.stdout) != "team-secret-2026" {
		t.Fatalf("auth export --raw = %q, want team-secret-2026", expRaw.stdout)
	}

	// Machine A: grant an additional CI master key without needing plaintext creds.
	grantRes := mustOK(t, runGVC(t, repo, envA, "auth", "grant", "--generate-key", "--label", "github-ci"), "auth grant")
	var ciKey string
	for _, line := range strings.Split(grantRes.stdout, "\n") {
		if s := strings.TrimSpace(line); strings.HasPrefix(s, "gvc-key-") {
			ciKey = s
		}
	}
	if ciKey == "" {
		t.Fatalf("auth grant did not output gvc-key-...:\n%s", grantRes.stdout)
	}
	recRes := mustOK(t, runGVC(t, repo, envA, "auth", "recipients"), "auth recipients")
	mustContain(t, recRes.stdout, "2 recipient(s)", "recipients count")
	mustContain(t, recRes.stdout, "github-ci", "recipients label")

	// Wipe local cache & workspace to simulate fresh machines.
	if err := os.RemoveAll(filepath.Join(repo, ".gvc", "cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "model.bin")); err != nil {
		t.Fatal(err)
	}

	// Blank CI runner without secret must fail fast (never hang).
	mustFail(t, runGVC(t, repo, []string{"HOME=" + homeCI, "CI=true"}, "pull", "model.bin.gvc"), "CI pull without secret", "could not unlock")

	// Blank CI runner with GVC_PASSWORD succeeds.
	ciPull := mustOK(t, runGVC(t, repo, []string{"HOME=" + homeCI, "CI=true", "GVC_PASSWORD=team-secret-2026"}, "pull", "model.bin.gvc"), "CI pull with GVC_PASSWORD")
	mustContain(t, ciPull.stdout, "1 object(s) fetched, 1 file(s) checked out", "CI pull output")
	if got := md5File(t, filepath.Join(repo, "model.bin")); got != md5Bytes(payload) {
		t.Fatalf("CI pulled md5 mismatch")
	}

	// Blank CI runner with granted GVC_KEY also succeeds.
	ciCheck := mustOK(t, runGVC(t, repo, []string{"HOME=" + homeCI, "CI=true", "GVC_KEY=" + ciKey}, "check"), "CI check with GVC_KEY")
	mustContain(t, ciCheck.stdout, "GVC_KEY", "CI check auth source")

	// Blank Dev Machine B: unlock once, then pull with zero env vars.
	if err := os.RemoveAll(filepath.Join(repo, ".gvc", "cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "model.bin")); err != nil {
		t.Fatal(err)
	}
	envB := []string{"HOME=" + homeB}
	mustOK(t, runGVC(t, repo, envB, "auth", "unlock", "--password", "team-secret-2026"), "machine B unlock")
	devPull := mustOK(t, runGVC(t, repo, envB, "pull", "model.bin.gvc"), "machine B cached pull")
	mustContain(t, devPull.stdout, "1 object(s) fetched, 1 file(s) checked out", "machine B pull")
	if got := md5File(t, filepath.Join(repo, "model.bin")); got != md5Bytes(payload) {
		t.Fatalf("machine B pulled md5 mismatch")
	}
}

func TestE2EAuthLoginLogoutAndCredentialHelper(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	home := filepath.Join(root, "home")
	for _, d := range []string{repo, home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	stub := newS3Stub()
	srv := httptest.NewServer(stub)
	defer srv.Close()

	env := []string{"HOME=" + home}
	mustOK(t, runGVC(t, repo, env, "init", "s3://helper-bucket/data", "--endpoint-url", srv.URL, "--region", "us-east-1"), "init")

	// 1. Login S3 -> status -> check -> logout -> check fails.
	mustOK(t, runGVC(t, repo, env, "auth", "login", "s3",
		"--access-key-id", "LOGIN_AK",
		"--secret-access-key", "LOGIN_SK",
		"--endpoint-url", srv.URL,
		"--region", "us-east-1"), "auth login s3")
	stRes := mustOK(t, runGVC(t, repo, env, "auth", "status"), "auth status")
	mustContain(t, stRes.stdout, "s3://helper-bucket/data", "auth status remote")
	mustOK(t, runGVC(t, repo, env, "check"), "check after login")
	mustOK(t, runGVC(t, repo, env, "auth", "logout", "s3"), "auth logout s3")
	mustFail(t, runGVC(t, repo, env, "check"), "check after logout", "no S3 credentials")

	// 2. External credential_helper protocol v1 (verifies GVC_PROTOCOL_VERSION=1 and remote env vars).
	helperScript := filepath.Join(root, "cred-helper.sh")
	writeFile(t, helperScript, []byte(fmt.Sprintf(`#!/bin/sh
set -e
test "$GVC_PROTOCOL_VERSION" = "1"
test "$GVC_REMOTE_SCHEME" = "s3"
test "$GVC_REMOTE_NAME" = "origin"
printf '{"access_key_id":"HELPER_AK","secret_access_key":"HELPER_SK","endpoint_url":"%s","region":"us-east-1"}
'
`, srv.URL)))
	if err := os.Chmod(helperScript, 0o755); err != nil {
		t.Fatal(err)
	}
	chk := mustOK(t, runGVC(t, repo, append(env, "GVC_CREDENTIAL_HELPER="+helperScript), "check"), "check via credential_helper")
	mustContain(t, chk.stdout, "helper:", "check helper source")
}

func TestE2EWorktreeSharedCacheAndDoctor(t *testing.T) {
	root := t.TempDir()
	sharedCache := filepath.Join(root, "shared-cache")
	remoteDir := filepath.Join(root, "remote")
	wt1 := filepath.Join(root, "wt1")
	wt2 := filepath.Join(root, "wt2")
	for _, d := range []string{remoteDir, wt1, wt2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	env := []string{"GVC_CACHE_DIR=" + sharedCache}
	mustOK(t, runGVC(t, wt1, env, "init", remoteDir), "init wt1")
	writeFile(t, filepath.Join(wt1, "clip.bin"), []byte("shared-cache-bytes"))
	mustOK(t, runGVC(t, wt1, env, "add", "clip.bin"), "add wt1")

	// Copy only .gvc/config and clip.bin.gvc to wt2 (nothing pushed to remote).
	mustOK(t, runGVC(t, wt2, env, "init", remoteDir), "init wt2")
	writeFile(t, filepath.Join(wt2, "clip.bin.gvc"), []byte(readFileString(t, filepath.Join(wt1, "clip.bin.gvc"))))

	// wt2 checks out directly from the shared GVC_CACHE_DIR without touching remote.
	mustOK(t, runGVC(t, wt2, env, "checkout", "clip.bin.gvc"), "checkout wt2 from shared cache")
	if got := readFileString(t, filepath.Join(wt2, "clip.bin")); got != "shared-cache-bytes" {
		t.Fatalf("wt2 checkout content = %q, want shared-cache-bytes", got)
	}

	// doctor and version sanity checks.
	doc := mustOK(t, runGVC(t, wt2, env, "doctor"), "doctor")
	mustContain(t, doc.stdout, "cache dir: "+sharedCache, "doctor cache dir")
	mustContain(t, doc.stdout, "default remote: origin -> "+remoteDir, "doctor remote")
	ver := mustOK(t, runGVC(t, wt2, env, "version"), "version")
	mustContain(t, ver.stdout, "gvc ", "version output")
}

func TestE2EProxyFailFastAndNoProxyBypass(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := newS3Stub()
	srv := httptest.NewServer(stub)
	defer srv.Close()

	s3Env := []string{"AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test"}
	mustOK(t, runGVC(t, repo, s3Env, "init", "s3://proxy-bucket/data", "--endpoint-url", srv.URL, "--region", "us-east-1"), "init")

	// Dead proxy must fail fast on pre-flight probe.
	deadProxyEnv := append(s3Env, "HTTPS_PROXY=http://127.0.0.1:1")
	mustFail(t, runGVC(t, repo, deadProxyEnv, "check"), "check with dead proxy", "proxy")

	// --no-proxy bypasses the dead env proxy and reaches the local stub cleanly.
	mustOK(t, runGVC(t, repo, deadProxyEnv, "--no-proxy", "check"), "check with --no-proxy")
}

func TestE2ERemoveAndCloudGC(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	gitRun := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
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

	gitRun("init", "-b", "main")
	mustOK(t, runGVC(t, repo, nil, "init", remoteDir), "init")

	// Add and push keep.bin on main.
	writeFile(t, filepath.Join(repo, "keep.bin"), []byte("keep-on-main"))
	mustOK(t, runGVC(t, repo, nil, "add", "keep.bin"), "add keep.bin")
	mustOK(t, runGVC(t, repo, nil, "push"), "push keep.bin")
	gitRun("add", "keep.bin.gvc", ".gitignore", ".gvc/config")
	gitRun("commit", "-m", "initial")

	// Branch side keeps branch.bin (does not reference drop.bin).
	gitRun("checkout", "-b", "side")
	writeFile(t, filepath.Join(repo, "branch.bin"), []byte("only-on-side-branch"))
	mustOK(t, runGVC(t, repo, nil, "add", "branch.bin"), "add branch.bin")
	mustOK(t, runGVC(t, repo, nil, "push"), "push branch.bin")
	gitRun("add", "branch.bin.gvc", ".gitignore")
	gitRun("commit", "-m", "side")

	// Back to main: add & push drop.bin, commit, then remove drop.bin with --outs.
	gitRun("checkout", "main")
	writeFile(t, filepath.Join(repo, "drop.bin"), []byte("drop-later"))
	mustOK(t, runGVC(t, repo, nil, "add", "drop.bin"), "add drop.bin")
	mustOK(t, runGVC(t, repo, nil, "push"), "push drop.bin")
	gitRun("add", "drop.bin.gvc", ".gitignore")
	gitRun("commit", "-m", "add drop.bin")

	rmRes := mustOK(t, runGVC(t, repo, nil, "rm", "--outs", "drop.bin.gvc"), "rm --outs")
	mustContain(t, rmRes.stdout, "removed 1 pointer(s) and 1 output(s)", "rm output")
	if _, err := os.Stat(filepath.Join(repo, "drop.bin.gvc")); !os.IsNotExist(err) {
		t.Fatal("drop.bin.gvc should be deleted")
	}
	if _, err := os.Stat(filepath.Join(repo, "drop.bin")); !os.IsNotExist(err) {
		t.Fatal("drop.bin should be deleted with --outs")
	}
	gitRun("add", "-A")
	gitRun("commit", "-m", "drop drop.bin")

	// Safety guards for cloud GC.
	mustFail(t, runGVC(t, repo, nil, "gc", "--cloud"), "cloud gc without scope", "explicit scope")
	mustFail(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace"), "cloud gc without force", "--force")
	mustFail(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--force", "keep.bin.gvc"), "cloud gc with target", "specific target")

	// Dry-run cloud GC with --workspace --all-branches: drop.bin is unreferenced, branch.bin & keep.bin are kept.
	dry := mustOK(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--all-branches", "--dry"), "cloud gc dry")
	mustContain(t, dry.stdout, "gc (cloud): would remove 1 object(s)", "cloud gc dry output")
	mustContain(t, dry.stdout, md5Bytes([]byte("drop-later")), "cloud gc dry lists drop.bin hash")

	// Real cloud GC with --force deletes drop.bin from remote while preserving side branch.
	real := mustOK(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--all-branches", "--force"), "cloud gc force")
	mustContain(t, real.stdout, "gc (cloud): removed 1 object(s)", "cloud gc force output")
	mustContain(t, real.stdout, "2 kept", "cloud gc kept count")

	dropHash := md5Bytes([]byte("drop-later"))
	branchHash := md5Bytes([]byte("only-on-side-branch"))
	if _, err := os.Stat(filepath.Join(remoteDir, "files", "md5", dropHash[:2], dropHash[2:])); !os.IsNotExist(err) {
		t.Fatal("drop.bin object should have been deleted from remote")
	}
	if _, err := os.Stat(filepath.Join(remoteDir, "files", "md5", branchHash[:2], branchHash[2:])); err != nil {
		t.Fatalf("branch.bin object should have been preserved on remote: %v", err)
	}
}

func TestE2EGCMissingDirManifests(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	mustOK(t, runGVC(t, repo, nil, "init", remoteDir), "init")

	writeFile(t, filepath.Join(repo, "keep", "keep.bin"), []byte("keep-member"))
	writeFile(t, filepath.Join(repo, "lost-a", "a.bin"), []byte("lost-a-member"))
	writeFile(t, filepath.Join(repo, "lost-b", "b.bin"), []byte("lost-b-member"))
	mustOK(t, runGVC(t, repo, nil, "add", "keep", "lost-a", "lost-b"), "add dirs")
	mustOK(t, runGVC(t, repo, nil, "push"), "push dirs")

	keepManifest := pointerMD5(t, filepath.Join(repo, "keep.gvc"))
	lostAManifest := pointerMD5(t, filepath.Join(repo, "lost-a.gvc"))
	lostBManifest := pointerMD5(t, filepath.Join(repo, "lost-b.gvc"))
	keepMember := md5Bytes([]byte("keep-member"))
	lostAMember := md5Bytes([]byte("lost-a-member"))
	lostBMember := md5Bytes([]byte("lost-b-member"))

	removeCacheObject(t, repo, keepManifest)
	removeCacheObject(t, repo, lostAManifest)
	removeCacheObject(t, repo, lostBManifest)
	removeRemoteObject(t, remoteDir, lostAManifest)
	removeRemoteObject(t, remoteDir, lostBManifest)

	localDry := runGVC(t, repo, nil, "gc", "--dry")
	mustFail(t, localDry, "local gc dry with missing manifests", "cannot gc")
	mustContain(t, localDry.stderr, keepManifest, "local gc lists recoverable missing manifest")
	mustContain(t, localDry.stderr, lostAManifest, "local gc lists first lost manifest")
	mustContain(t, localDry.stderr, lostBManifest, "local gc lists second lost manifest")

	dry := mustOK(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--dry"), "cloud gc dry with lost manifests")
	mustContain(t, dry.stderr, lostAManifest, "cloud gc warns about first lost manifest")
	mustContain(t, dry.stderr, lostBManifest, "cloud gc warns about second lost manifest")
	mustContain(t, dry.stderr, "may be deleted as unreferenced", "cloud gc warning explains member risk")
	if strings.Contains(dry.stderr, keepManifest) {
		t.Fatalf("cloud gc warned about recoverable manifest %s:\n%s", keepManifest, dry.stderr)
	}
	mustContain(t, dry.stdout, lostAMember, "dry-run lists lost member A")
	mustContain(t, dry.stdout, lostBMember, "dry-run lists lost member B")
	if strings.Contains(dry.stdout, keepMember) {
		t.Fatalf("dry-run listed referenced member %s:\n%s", keepMember, dry.stdout)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, lostAMember)); err != nil {
		t.Fatalf("dry-run deleted lost member A: %v", err)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, keepMember)); err != nil {
		t.Fatalf("dry-run deleted kept member: %v", err)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, keepManifest)); err != nil {
		t.Fatalf("dry-run deleted recoverable manifest: %v", err)
	}

	real := mustOK(t, runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--force"), "cloud gc force with lost manifests")
	mustContain(t, real.stderr, lostAManifest, "real cloud gc still warns about lost manifests")
	if _, err := os.Stat(remoteObjectPath(remoteDir, lostAMember)); !os.IsNotExist(err) {
		t.Fatal("lost member A should have been deleted from remote")
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, lostBMember)); !os.IsNotExist(err) {
		t.Fatal("lost member B should have been deleted from remote")
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, keepMember)); err != nil {
		t.Fatalf("referenced member should remain on remote: %v", err)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, keepManifest)); err != nil {
		t.Fatalf("manifest recovered from remote should remain: %v", err)
	}
}

func TestE2EGCWarnsWhenCloudWalkFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-denied walk requires a non-root user")
	}

	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	remoteDir := filepath.Join(root, "remote")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, nil, "init", remoteDir), "init")

	writeFile(t, filepath.Join(repo, "keep", "keep.bin"), []byte("keep-member"))
	writeFile(t, filepath.Join(repo, "lost", "lost.bin"), []byte("lost-member"))
	mustOK(t, runGVC(t, repo, nil, "add", "keep", "lost"), "add dirs")
	mustOK(t, runGVC(t, repo, nil, "push"), "push dirs")

	lostManifest := pointerMD5(t, filepath.Join(repo, "lost.gvc"))
	keepMember := md5Bytes([]byte("keep-member"))
	lostMember := md5Bytes([]byte("lost-member"))
	removeCacheObject(t, repo, lostManifest)
	removeRemoteObject(t, remoteDir, lostManifest)

	md5Root := filepath.Join(remoteDir, "files", "md5")
	if err := os.Chmod(md5Root, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(md5Root, 0o755) })

	res := runGVC(t, repo, nil, "gc", "--cloud", "--workspace", "--dry")
	mustFail(t, res, "cloud gc dry with unreadable remote listing", "")
	mustContain(t, res.stderr, lostManifest, "failed cloud gc still warns about lost manifest")
	mustContain(t, res.stderr, "may be deleted as unreferenced", "failed cloud gc warning explains member risk")
	if err := os.Chmod(md5Root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, lostMember)); err != nil {
		t.Fatalf("failed dry-run deleted lost member: %v", err)
	}
	if _, err := os.Stat(remoteObjectPath(remoteDir, keepMember)); err != nil {
		t.Fatalf("failed dry-run deleted kept member: %v", err)
	}
}

func pointerMD5(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "md5:") || strings.HasPrefix(line, "- md5:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "- "), "md5:"))
		}
	}
	t.Fatalf("no md5 in pointer %s:\n%s", path, data)
	return ""
}

func remoteObjectPath(remoteDir, hash string) string {
	name := hash
	suffix := ""
	if strings.HasSuffix(hash, ".dir") {
		name = strings.TrimSuffix(hash, ".dir")
		suffix = ".dir"
	}
	return filepath.Join(remoteDir, "files", "md5", name[:2], name[2:]+suffix)
}

func removeRemoteObject(t *testing.T, remoteDir, hash string) {
	t.Helper()
	p := remoteObjectPath(remoteDir, hash)
	if err := os.Chmod(p, 0o644); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatalf("remove remote object %s: %v", hash, err)
	}
}

func removeCacheObject(t *testing.T, repo, hash string) {
	t.Helper()
	name := hash
	suffix := ""
	if strings.HasSuffix(hash, ".dir") {
		name = strings.TrimSuffix(hash, ".dir")
		suffix = ".dir"
	}
	p := filepath.Join(repo, ".gvc", "cache", "files", "md5", name[:2], name[2:]+suffix)
	if err := os.Chmod(p, 0o644); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatalf("remove cache object %s: %v", hash, err)
	}
}

func TestE2EAuthUnlockServer(t *testing.T) {
	tmp := t.TempDir()
	homeSeal := filepath.Join(tmp, "home-seal")
	homeCloud := filepath.Join(tmp, "home-cloud")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	envSeal := []string{"HOME=" + homeSeal}
	mustOK(t, runGVC(t, repo, envSeal, "init", "s3://demo-bucket/prefix"), "init")

	credsPath := filepath.Join(tmp, "s3-creds.json")
	credsJSON := `{"scheme":"s3","access_key_id":"AKIA_SERVER_TEST","secret_access_key":"SECRET_SERVER_TEST","region":"us-east-1"}`
	if err := os.WriteFile(credsPath, []byte(credsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	mustOK(t, runGVC(t, repo, envSeal, "auth", "seal", "--from-file", credsPath, "--password", "cloud-pass-99"), "auth seal")

	// Start `gvc auth unlock --server` in a fresh headless/CI home without stdin.
	cmd := exec.Command(gvcBin, "auth", "unlock", "--server", "--listen", "127.0.0.1:0", "--timeout", "15s")
	cmd.Dir = repo
	cmd.Env = hermeticEnv([]string{"HOME=" + homeCloud, "CI=true"})
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start unlock --server: %v", err)
	}

	urlCh := make(chan string, 1)
	var stdoutAll bytes.Buffer
	go func() {
		buf := make([]byte, 4096)
		re := regexp.MustCompile(`http://127\.0\.0\.1:\d+/`)
		for {
			n, rerr := stdoutPipe.Read(buf)
			if n > 0 {
				stdoutAll.Write(buf[:n])
				if m := re.FindString(stdoutAll.String()); m != "" {
					select {
					case urlCh <- m:
					default:
					}
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	var unlockURL string
	select {
	case unlockURL = <-urlCh:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("timed out waiting for unlock URL; stdout=%q stderr=%q", stdoutAll.String(), stderrBuf.String())
	}

	resp, err := http.Get(unlockURL)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("GET %s: %v", unlockURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = cmd.Process.Kill()
		t.Fatalf("GET status = %d, want 200", resp.StatusCode)
	}
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`).FindSubmatch(body)
	if len(m) != 2 {
		_ = cmd.Process.Kill()
		t.Fatalf("missing csrf token in form: %s", body)
	}
	csrf := string(m[1])

	// Wrong password returns 401 and keeps server alive.
	badResp, err := http.PostForm(unlockURL, url.Values{"csrf": {csrf}, "secret": {"wrong"}})
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("POST wrong password: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		_ = cmd.Process.Kill()
		t.Fatalf("wrong password status = %d, want 401", badResp.StatusCode)
	}

	// Correct password returns 200 and causes the CLI to cache the key and exit 0.
	okResp, err := http.PostForm(unlockURL, url.Values{"csrf": {csrf}, "secret": {"cloud-pass-99"}})
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("POST valid password: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		_ = cmd.Process.Kill()
		t.Fatalf("valid password status = %d, want 200", okResp.StatusCode)
	}

	if err := cmd.Wait(); err != nil {
		t.Fatalf("unlock --server exited with error: %v\nstdout: %s\nstderr: %s", err, stdoutAll.String(), stderrBuf.String())
	}

	// Verify the key was cached in homeCloud.
	exp := mustOK(t, runGVC(t, repo, []string{"HOME=" + homeCloud}, "auth", "export", "--raw"), "auth export")
	if strings.TrimSpace(exp.stdout) != "cloud-pass-99" {
		t.Fatalf("cached key = %q, want cloud-pass-99", strings.TrimSpace(exp.stdout))
	}
}
