package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEd25519ToX25519RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xPub, err := ed25519PubToX25519(pub)
	if err != nil {
		t.Fatalf("ed25519PubToX25519: %v", err)
	}
	xPriv, err := ed25519SeedToX25519(priv.Seed())
	if err != nil {
		t.Fatalf("ed25519SeedToX25519: %v", err)
	}
	if !bytes.Equal(xPub.Bytes(), xPriv.PublicKey().Bytes()) {
		t.Fatalf("X25519 public key mismatch:\n  from ed25519 pub:  %x\n  from ed25519 seed: %x", xPub.Bytes(), xPriv.PublicKey().Bytes())
	}

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := eph.ECDH(xPub)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := xPriv.ECDH(eph.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1, s2) {
		t.Fatalf("ECDH shared secret mismatch")
	}
}

func TestSealUnsealMultiRecipientSSHAndCIKey(t *testing.T) {
	tmp := t.TempDir()
	sshKeyPath := filepath.Join(tmp, "id_ed25519")
	cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "alice@devbox", "-f", sshKeyPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen unavailable: %v (%s)", err, string(out))
	}
	pubBytes, err := os.ReadFile(sshKeyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := os.ReadFile(sshKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	ciKey, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ciKey, "gvc-key-") {
		t.Fatalf("unexpected master key format: %s", ciKey)
	}

	payload := &Payload{
		Remotes: map[string]RemoteEntry{
			"assets": {
				Scheme:       "gdrive",
				ClientID:     "cid.apps.googleusercontent.com",
				ClientSecret: "csec",
				RefreshToken: "1//refresh-token",
			},
			"r2": {
				Scheme:          "s3",
				AccessKeyID:     "AKIA_TEST",
				SecretAccessKey: "SECRET_TEST",
				EndpointURL:     "https://acct.r2.cloudflarestorage.com",
				Region:          "auto",
			},
		},
	}

	env, err := Seal("", payload, []RecipientSpec{
		{SSHPublicKeyLine: string(pubBytes)},
		{MasterKeyOrPassphrase: ciKey, Label: "github-actions"},
		{MasterKeyOrPassphrase: "team-passphrase-123", Label: "backup-passphrase"},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Save & reload from disk
	repoDir := filepath.Join(tmp, "repo")
	envPath := EnvelopePath(repoDir)
	if err := SaveEnvelope(envPath, env); err != nil {
		t.Fatalf("SaveEnvelope: %v", err)
	}
	loaded, err := LoadEnvelope(envPath)
	if err != nil {
		t.Fatalf("LoadEnvelope: %v", err)
	}

	// 1. Unseal via CI GVC_KEY
	t.Setenv("GVC_KEY", ciKey)
	t.Setenv("GVC_SSH_KEY", "")
	p1, _, dek1, src1, err := AutoUnseal(repoDir)
	if err != nil {
		t.Fatalf("AutoUnseal with GVC_KEY: %v", err)
	}
	if !strings.Contains(src1, "GVC_KEY") || p1.Remotes["assets"].RefreshToken != "1//refresh-token" || p1.Remotes["r2"].AccessKeyID != "AKIA_TEST" {
		t.Fatalf("unexpected GVC_KEY unseal result: src=%q payload=%+v", src1, p1)
	}

	// 2. Unseal via inline GVC_SSH_KEY (CI deploy key)
	t.Setenv("GVC_KEY", "")
	t.Setenv("GVC_SSH_KEY", string(privBytes))
	p2, _, _, src2, err := AutoUnseal(repoDir)
	if err != nil {
		t.Fatalf("AutoUnseal with inline GVC_SSH_KEY: %v", err)
	}
	if !strings.Contains(src2, "GVC_SSH_KEY") || p2.Remotes["assets"].ClientID != "cid.apps.googleusercontent.com" {
		t.Fatalf("unexpected GVC_SSH_KEY unseal result: src=%q payload=%+v", src2, p2)
	}

	// 3. Unseal via passphrase
	p3, _, err := UnsealWithKey(loaded, "team-passphrase-123")
	if err != nil || p3.Remotes["r2"].SecretAccessKey != "SECRET_TEST" {
		t.Fatalf("UnsealWithKey passphrase failed: %v", err)
	}

	// 4. Add a new CI key recipient without needing original plaintext
	ciKey2, _ := GenerateMasterKey()
	if err := AddRecipients(loaded, dek1, []RecipientSpec{{MasterKeyOrPassphrase: ciKey2, Label: "ci-2"}}); err != nil {
		t.Fatalf("AddRecipients: %v", err)
	}
	p4, _, err := UnsealWithKey(loaded, ciKey2)
	if err != nil || p4.Remotes["assets"].RefreshToken != "1//refresh-token" {
		t.Fatalf("UnsealWithKey after AddRecipients failed: %v", err)
	}

	// 5. Wrong key must fail
	if _, _, err := UnsealWithKey(loaded, "wrong-passphrase"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
}

func TestAutoUnsealPasswordCachedAndCIFailFast(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	repoDir := filepath.Join(tmp, "repo")
	t.Setenv("HOME", homeDir)
	t.Setenv("GVC_KEY", "")
	t.Setenv("GVC_PASSWORD", "")
	t.Setenv("GVC_SSH_KEY", "")

	payload := &Payload{
		Remotes: map[string]RemoteEntry{
			"origin": {
				Scheme:          "s3",
				AccessKeyID:     "AKIA_PW",
				SecretAccessKey: "SECRET_PW",
				Region:          "us-east-1",
			},
		},
	}

	env, err := Seal("", payload, []RecipientSpec{
		{MasterKeyOrPassphrase: "my-memorable-repo-pw", Label: "repo-password"},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := SaveEnvelope(EnvelopePath(repoDir), env); err != nil {
		t.Fatalf("SaveEnvelope: %v", err)
	}

	// 1. In CI with no env var and no cached key, AutoUnsealOrPrompt must fail fast without hanging.
	t.Setenv("CI", "true")
	if _, _, _, _, err := AutoUnsealOrPrompt(repoDir); err == nil {
		t.Fatalf("expected AutoUnsealOrPrompt to fail fast in CI without secret")
	}

	// 2. Unseal via GVC_PASSWORD in CI
	t.Setenv("GVC_PASSWORD", "my-memorable-repo-pw")
	p, _, _, src, err := AutoUnsealOrPrompt(repoDir)
	if err != nil {
		t.Fatalf("AutoUnsealOrPrompt with GVC_PASSWORD: %v", err)
	}
	if !strings.Contains(src, "GVC_PASSWORD") || p.Remotes["origin"].AccessKeyID != "AKIA_PW" {
		t.Fatalf("unexpected GVC_PASSWORD result: src=%q payload=%+v", src, p)
	}

	// 3. Cache locally and unseal with no env vars set
	t.Setenv("GVC_PASSWORD", "")
	t.Setenv("CI", "")
	if _, err := SaveCachedKey(env.RepoID, "my-memorable-repo-pw"); err != nil {
		t.Fatalf("SaveCachedKey: %v", err)
	}
	p2, _, _, src2, err := AutoUnseal(repoDir)
	if err != nil {
		t.Fatalf("AutoUnseal from cache: %v", err)
	}
	if !strings.Contains(src2, "cached") || p2.Remotes["origin"].SecretAccessKey != "SECRET_PW" {
		t.Fatalf("unexpected cached unseal result: src=%q payload=%+v", src2, p2)
	}
}
