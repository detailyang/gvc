package seal

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvelopeVersion = 1
	DefaultRelPath  = ".gvc/credentials.enc"
)

// Envelope is the Git-committable encrypted credentials file (.gvc/credentials.enc).
// The payload is encrypted once with a random 256-bit DEK using AES-256-GCM, and
// the DEK is wrapped independently for each authorized recipient (SSH key, CI master
// key, or passphrase).
type Envelope struct {
	Version    int         `json:"version"`
	RepoID     string      `json:"repo_id"`
	Cipher     string      `json:"cipher"`
	Recipients []Recipient `json:"recipients"`
	Nonce      string      `json:"nonce"`
	Ciphertext string      `json:"ciphertext"`
}

// Recipient holds one wrapped copy of the envelope's 256-bit DEK.
type Recipient struct {
	Type        string `json:"type"` // "key" | "passphrase" | "ssh-ed25519"
	Label       string `json:"label,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // SSH SHA256 fingerprint
	Salt        string `json:"salt,omitempty"`        // base64url (key / passphrase)
	Iterations  int    `json:"iterations,omitempty"`  // PBKDF2 iterations (passphrase)
	EPK         string `json:"epk,omitempty"`         // ephemeral X25519 pubkey (ssh-ed25519)
	Nonce       string `json:"nonce"`                 // AES-256-GCM nonce for wrapped DEK
	WrappedDEK  string `json:"wrapped_dek"`           // AES-256-GCM ciphertext of DEK
}

// Payload is the decrypted credentials bundle stored inside .gvc/credentials.enc.
type Payload struct {
	Remotes map[string]RemoteEntry `json:"remotes"`
}

// RemoteEntry holds credentials for one named remote (gdrive or s3).
type RemoteEntry struct {
	Scheme string `json:"scheme"` // "gdrive" | "s3"

	// Google Drive (OAuth2 refresh, Service Account JSON, or direct access token)
	Type         string `json:"type,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	ClientEmail  string `json:"client_email,omitempty"`
	PrivateKey   string `json:"private_key,omitempty"`
	TokenURI     string `json:"token_uri,omitempty"`

	// S3-compatible
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	EndpointURL     string `json:"endpoint_url,omitempty"`
	Region          string `json:"region,omitempty"`
}

// RecipientSpec describes a recipient to authorize when sealing or granting access.
type RecipientSpec struct {
	// MasterKeyOrPassphrase: if prefixed with "gvc-key-", uses fast HKDF-SHA256 ("key");
	// otherwise uses PBKDF2-HMAC-SHA256 ("passphrase").
	MasterKeyOrPassphrase string
	// SSHPublicKeyLine: an OpenSSH "ssh-ed25519 AAAA... [comment]" public key line.
	SSHPublicKeyLine string
	// Optional human-readable label (e.g. "ci-github-actions", "alice@laptop").
	Label string
}

// EnvelopePath returns <repoRoot>/.gvc/credentials.enc.
func EnvelopePath(repoRoot string) string {
	return filepath.Join(repoRoot, ".gvc", "credentials.enc")
}

// Seal encrypts payload into an Envelope for one or more recipients.
func Seal(repoID string, payload *Payload, specs []RecipientSpec) (*Envelope, error) {
	if len(specs) == 0 {
		return nil, errors.New("at least one recipient (SSH public key, master key, or passphrase) is required")
	}
	if repoID == "" {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		repoID = hex.EncodeToString(raw)
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}

	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	nonce, ct, err := aesGCMEncrypt(dek, plain, []byte(envelopeAAD))
	if err != nil {
		return nil, err
	}

	var recs []Recipient
	for _, spec := range specs {
		rec, err := wrapDEK(dek, spec)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}

	return &Envelope{
		Version:    EnvelopeVersion,
		RepoID:     repoID,
		Cipher:     "AES-256-GCM",
		Recipients: recs,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// AddRecipients unseals the envelope's DEK using an existing identity, appends new
// recipients, and returns the updated envelope without needing the original plaintext.
func AddRecipients(env *Envelope, dek []byte, specs []RecipientSpec) error {
	for _, spec := range specs {
		rec, err := wrapDEK(dek, spec)
		if err != nil {
			return err
		}
		env.Recipients = append(env.Recipients, rec)
	}
	return nil
}

func wrapDEK(dek []byte, spec RecipientSpec) (Recipient, error) {
	if strings.TrimSpace(spec.SSHPublicKeyLine) != "" {
		edPub, fp, comment, err := ParseSSHEd25519PublicKey(spec.SSHPublicKeyLine)
		if err != nil {
			return Recipient{}, err
		}
		rcptX25519, err := ed25519PubToX25519(edPub)
		if err != nil {
			return Recipient{}, err
		}
		ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return Recipient{}, err
		}
		shared, err := ephPriv.ECDH(rcptX25519)
		if err != nil {
			return Recipient{}, err
		}
		salt := append(ephPriv.PublicKey().Bytes(), rcptX25519.Bytes()...)
		wrapKey := hkdfSHA256(shared, salt, []byte("gvc-ssh-ed25519-v1"))
		nonce, wrapped, err := aesGCMEncrypt(wrapKey, dek, []byte(fp))
		if err != nil {
			return Recipient{}, err
		}
		label := strings.TrimSpace(spec.Label)
		if label == "" {
			label = comment
		}
		return Recipient{
			Type:        "ssh-ed25519",
			Label:       label,
			Fingerprint: fp,
			EPK:         base64.RawURLEncoding.EncodeToString(ephPriv.PublicKey().Bytes()),
			Nonce:       base64.RawURLEncoding.EncodeToString(nonce),
			WrappedDEK:  base64.RawURLEncoding.EncodeToString(wrapped),
		}, nil
	}

	secret := strings.TrimSpace(spec.MasterKeyOrPassphrase)
	if secret == "" {
		return Recipient{}, errors.New("recipient spec has neither SSH public key nor key/passphrase")
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Recipient{}, err
	}

	if IsMasterKey(secret) {
		rawKey, err := decodeMasterKey(secret)
		if err != nil {
			return Recipient{}, err
		}
		wrapKey := hkdfSHA256(rawKey, salt, []byte("gvc-master-key-v1"))
		nonce, wrapped, err := aesGCMEncrypt(wrapKey, dek, []byte("key"))
		if err != nil {
			return Recipient{}, err
		}
		label := strings.TrimSpace(spec.Label)
		if label == "" {
			label = "ci-master-key"
		}
		return Recipient{
			Type:       "key",
			Label:      label,
			Salt:       base64.RawURLEncoding.EncodeToString(salt),
			Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
			WrappedDEK: base64.RawURLEncoding.EncodeToString(wrapped),
		}, nil
	}

	// Human passphrase recipient (PBKDF2-HMAC-SHA256)
	wrapKey := pbkdf2SHA256([]byte(secret), salt, pbkdf2Iterations)
	nonce, wrapped, err := aesGCMEncrypt(wrapKey, dek, []byte("passphrase"))
	if err != nil {
		return Recipient{}, err
	}
	label := strings.TrimSpace(spec.Label)
	if label == "" {
		label = "passphrase"
	}
	return Recipient{
		Type:       "passphrase",
		Label:      label,
		Salt:       base64.RawURLEncoding.EncodeToString(salt),
		Iterations: pbkdf2Iterations,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		WrappedDEK: base64.RawURLEncoding.EncodeToString(wrapped),
	}, nil
}

// UnsealWithKey decrypts the envelope using a master key ("gvc-key-...") or passphrase.
func UnsealWithKey(env *Envelope, secret string) (*Payload, []byte, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, nil, errors.New("empty key or passphrase")
	}
	for _, r := range env.Recipients {
		if r.Type == "key" && IsMasterKey(secret) {
			rawKey, err := decodeMasterKey(secret)
			if err != nil {
				continue
			}
			salt, err := base64.RawURLEncoding.DecodeString(r.Salt)
			if err != nil {
				continue
			}
			nonce, err := base64.RawURLEncoding.DecodeString(r.Nonce)
			if err != nil {
				continue
			}
			wrapped, err := base64.RawURLEncoding.DecodeString(r.WrappedDEK)
			if err != nil {
				continue
			}
			wrapKey := hkdfSHA256(rawKey, salt, []byte("gvc-master-key-v1"))
			dek, err := aesGCMDecrypt(wrapKey, nonce, wrapped, []byte("key"))
			if err == nil {
				p, err := decryptPayload(env, dek)
				return p, dek, err
			}
		}
		if r.Type == "passphrase" {
			salt, err := base64.RawURLEncoding.DecodeString(r.Salt)
			if err != nil {
				continue
			}
			nonce, err := base64.RawURLEncoding.DecodeString(r.Nonce)
			if err != nil {
				continue
			}
			wrapped, err := base64.RawURLEncoding.DecodeString(r.WrappedDEK)
			if err != nil {
				continue
			}
			iters := r.Iterations
			if iters <= 0 {
				iters = pbkdf2Iterations
			}
			wrapKey := pbkdf2SHA256([]byte(secret), salt, iters)
			dek, err := aesGCMDecrypt(wrapKey, nonce, wrapped, []byte("passphrase"))
			if err == nil {
				p, err := decryptPayload(env, dek)
				return p, dek, err
			}
		}
	}
	return nil, nil, errors.New("key or passphrase did not match any recipient in .gvc/credentials.enc")
}

// UnsealWithSSHKey decrypts the envelope using an unencrypted OpenSSH Ed25519 private key PEM.
func UnsealWithSSHKey(env *Envelope, pemData []byte) (*Payload, []byte, error) {
	seed, fp, err := ParseOpenSSHEd25519PrivateKey(pemData)
	if err != nil {
		return nil, nil, err
	}
	privX25519, err := ed25519SeedToX25519(seed)
	if err != nil {
		return nil, nil, err
	}
	pubBytes := privX25519.PublicKey().Bytes()

	for _, r := range env.Recipients {
		if r.Type != "ssh-ed25519" {
			continue
		}
		if r.Fingerprint != "" && r.Fingerprint != fp {
			continue
		}
		epkBytes, err := base64.RawURLEncoding.DecodeString(r.EPK)
		if err != nil {
			continue
		}
		epk, err := ecdh.X25519().NewPublicKey(epkBytes)
		if err != nil {
			continue
		}
		shared, err := privX25519.ECDH(epk)
		if err != nil {
			continue
		}
		salt := append(epkBytes, pubBytes...)
		wrapKey := hkdfSHA256(shared, salt, []byte("gvc-ssh-ed25519-v1"))
		nonce, err := base64.RawURLEncoding.DecodeString(r.Nonce)
		if err != nil {
			continue
		}
		wrapped, err := base64.RawURLEncoding.DecodeString(r.WrappedDEK)
		if err != nil {
			continue
		}
		dek, err := aesGCMDecrypt(wrapKey, nonce, wrapped, []byte(r.Fingerprint))
		if err == nil {
			p, err := decryptPayload(env, dek)
			return p, dek, err
		}
	}
	return nil, nil, fmt.Errorf("SSH key %s is not an authorized recipient in .gvc/credentials.enc", fp)
}

func decryptPayload(env *Envelope, dek []byte) (*Payload, error) {
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid envelope nonce: %w", err)
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid envelope ciphertext: %w", err)
	}
	plain, err := aesGCMDecrypt(dek, nonce, ct, []byte(envelopeAAD))
	if err != nil {
		return nil, fmt.Errorf("decrypt credentials payload: %w", err)
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("parse decrypted credentials payload: %w", err)
	}
	if p.Remotes == nil {
		p.Remotes = make(map[string]RemoteEntry)
	}
	return &p, nil
}

// LoadEnvelope reads .gvc/credentials.enc from disk.
func LoadEnvelope(path string) (*Envelope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if env.Version != EnvelopeVersion {
		return nil, fmt.Errorf("unsupported credentials envelope version %d", env.Version)
	}
	return &env, nil
}

// SaveEnvelope writes .gvc/credentials.enc atomically with 0644 (safe to commit to Git).
func SaveEnvelope(path string, env *Envelope) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// CachedKeyPath returns ~/.config/gvc/keys/<repoID>.key for a repo's cached unlock key.
func CachedKeyPath(repoID string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine home directory")
	}
	sum := sha256.Sum256([]byte(repoID))
	return filepath.Join(home, ".config", "gvc", "keys", hex.EncodeToString(sum[:8])+".key"), nil
}

// SaveCachedKey stores an unlock key/passphrase locally (0600) so the user never has to re-enter it.
func SaveCachedKey(repoID, key string) (string, error) {
	p, err := CachedKeyPath(repoID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(strings.TrimSpace(key)+"\n"), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// AutoUnseal tries all automatic, CI-friendly unlock sources in priority order:
//  1. GVC_KEY or GVC_PASSWORD env var (primary CI path — zero interaction)
//  2. GVC_SSH_KEY env var (inline OpenSSH Ed25519 PEM or file path — CI deploy key)
//  3. Local cached repo key (~/.config/gvc/keys/<hash>.key)
//  4. Default SSH key (~/.ssh/id_ed25519, if present)
func AutoUnseal(repoRoot string) (*Payload, *Envelope, []byte, string, error) {
	return unsealInternal(repoRoot, false)
}

// AutoUnsealOrPrompt behaves like AutoUnseal, and if .gvc/credentials.enc is still
// locked in an interactive terminal (never in CI), prompts once inline for the
// repository password, caches it locally (0600), and continues seamlessly.
func AutoUnsealOrPrompt(repoRoot string) (*Payload, *Envelope, []byte, string, error) {
	return unsealInternal(repoRoot, true)
}

func unsealInternal(repoRoot string, allowPrompt bool) (*Payload, *Envelope, []byte, string, error) {
	envPath := EnvelopePath(repoRoot)
	env, err := LoadEnvelope(envPath)
	if err != nil {
		return nil, nil, nil, "", err
	}

	var errs []string

	// 1. GVC_KEY / GVC_PASSWORD (CI-first single secret)
	for _, envName := range []string{"GVC_KEY", "GVC_PASSWORD"} {
		if key := strings.TrimSpace(os.Getenv(envName)); key != "" {
			p, dek, err := UnsealWithKey(env, key)
			if err == nil {
				return p, env, dek, fmt.Sprintf("sealed:.gvc/credentials.enc (%s)", envName), nil
			}
			errs = append(errs, envName+": "+err.Error())
		}
	}

	// 2. GVC_SSH_KEY (inline PEM or file path)
	if sshKey := strings.TrimSpace(os.Getenv("GVC_SSH_KEY")); sshKey != "" {
		var pemBytes []byte
		if strings.Contains(sshKey, "BEGIN OPENSSH PRIVATE KEY") {
			pemBytes = []byte(sshKey)
		} else {
			pemBytes, err = os.ReadFile(sshKey)
		}
		if err == nil {
			p, dek, uerr := UnsealWithSSHKey(env, pemBytes)
			if uerr == nil {
				return p, env, dek, "sealed:.gvc/credentials.enc (GVC_SSH_KEY)", nil
			}
			errs = append(errs, "GVC_SSH_KEY: "+uerr.Error())
		} else {
			errs = append(errs, "GVC_SSH_KEY read: "+err.Error())
		}
	}

	// 3. Cached local key (~/.config/gvc/keys/<hash>.key)
	if kp, err := CachedKeyPath(env.RepoID); err == nil {
		if raw, err := os.ReadFile(kp); err == nil {
			if key := strings.TrimSpace(string(raw)); key != "" {
				if p, dek, uerr := UnsealWithKey(env, key); uerr == nil {
					return p, env, dek, "sealed:.gvc/credentials.enc (cached)", nil
				}
			}
		}
	}

	// 4. Default ~/.ssh/id_ed25519 (if present and authorized)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		sshPath := filepath.Join(home, ".ssh", "id_ed25519")
		if pemBytes, err := os.ReadFile(sshPath); err == nil {
			p, dek, uerr := UnsealWithSSHKey(env, pemBytes)
			if uerr == nil {
				return p, env, dek, "sealed:.gvc/credentials.enc (~/.ssh/id_ed25519)", nil
			}
			errs = append(errs, "~/.ssh/id_ed25519: "+uerr.Error())
		}
	}

	// 5. Interactive TTY inline prompt (NEVER triggers in CI)
	if allowPrompt && IsInteractiveTTY() {
		pw, perr := PromptPassword("Password for .gvc/credentials.enc: ")
		if perr == nil && strings.TrimSpace(pw) != "" {
			p, dek, uerr := UnsealWithKey(env, pw)
			if uerr == nil {
				if _, serr := SaveCachedKey(env.RepoID, pw); serr == nil {
					fmt.Fprintln(os.Stderr, "gvc: unlocked .gvc/credentials.enc (cached for this machine)")
				}
				return p, env, dek, "sealed:.gvc/credentials.enc (prompt)", nil
			}
			errs = append(errs, "password: "+uerr.Error())
		}
	}

	hint := "found .gvc/credentials.enc, but could not unlock it; set GVC_PASSWORD or GVC_KEY (CI), or run `gvc auth unlock`"
	if len(errs) > 0 {
		hint += " (" + strings.Join(errs, "; ") + ")"
	}
	return nil, env, nil, "", errors.New(hint)
}
