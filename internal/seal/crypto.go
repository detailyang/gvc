package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	pbkdf2Iterations = 600_000
	envelopeAAD      = "gvc-credentials-v1"
)

// GenerateMasterKey generates a random 256-bit CI-friendly master key ("gvc-key-<base64url>").
func GenerateMasterKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "gvc-key-" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// IsMasterKey reports whether s is a generated gvc-key-... master key.
func IsMasterKey(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), "gvc-key-")
}

func decodeMasterKey(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "gvc-key-") {
		return nil, errors.New("not a gvc-key master key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, "gvc-key-"))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid gvc-key encoding (expected 32-byte base64url key)")
	}
	return raw, nil
}

// aesGCMEncrypt encrypts plaintext with a 32-byte key and random 12-byte nonce.
func aesGCMEncrypt(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return nonce, ciphertext, nil
}

// aesGCMDecrypt decrypts ciphertext with a 32-byte key and 12-byte nonce.
func aesGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid AES-GCM nonce length")
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// hkdfSHA256 derives a 32-byte key using RFC 5869 HKDF-SHA256.
func hkdfSHA256(ikm, salt, info []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write(info)
	expand.Write([]byte{1})
	return expand.Sum(nil)
}

// pbkdf2SHA256 derives a 32-byte key using RFC 2898 PBKDF2-HMAC-SHA256.
func pbkdf2SHA256(password, salt []byte, iter int) []byte {
	prf := hmac.New(sha256.New, password)
	prf.Write(salt)
	prf.Write([]byte{0, 0, 0, 1})
	u := prf.Sum(nil)
	out := make([]byte, len(u))
	copy(out, u)

	for i := 1; i < iter; i++ {
		prf.Reset()
		prf.Write(u)
		u = prf.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

// ed25519PubToX25519 converts a 32-byte Ed25519 public key to its corresponding
// 32-byte X25519 Montgomery u-coordinate: u = (1 + y) * (1 - y)^(-1) mod (2^255 - 19).
func ed25519PubToX25519(edPub []byte) (*ecdh.PublicKey, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d", len(edPub))
	}
	// p = 2^255 - 19
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

	// Ed25519 encodes y in little-endian with sign bit in bit 255.
	le := make([]byte, 32)
	copy(le, edPub)
	le[31] &^= 0x80
	// Convert little-endian bytes to big-endian for big.Int.SetBytes
	be := reverseBytes(le)
	y := new(big.Int).SetBytes(be)
	y.Mod(y, p)

	one := big.NewInt(1)
	num := new(big.Int).Add(one, y)
	num.Mod(num, p)

	den := new(big.Int).Sub(one, y)
	den.Mod(den, p)
	if den.Sign() == 0 {
		return nil, errors.New("degenerate ed25519 public key")
	}
	denInv := new(big.Int).ModInverse(den, p)
	if denInv == nil {
		return nil, errors.New("failed to invert ed25519 y-coordinate")
	}

	u := new(big.Int).Mul(num, denInv)
	u.Mod(u, p)

	uBE := u.FillBytes(make([]byte, 32))
	uLE := reverseBytes(uBE)
	return ecdh.X25519().NewPublicKey(uLE)
}

// ed25519SeedToX25519 converts a 32-byte Ed25519 private seed to its corresponding
// X25519 private key (standard RFC 8032 SHA-512 clamping).
func ed25519SeedToX25519(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed length %d", len(seed))
	}
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

func reverseBytes(in []byte) []byte {
	out := make([]byte, len(in))
	for i := range in {
		out[len(in)-1-i] = in[i]
	}
	return out
}

// ParseSSHEd25519PublicKey parses a standard OpenSSH "ssh-ed25519 AAAA... [comment]" line
// and returns the raw 32-byte Ed25519 public key, SHA256 fingerprint, and optional comment.
func ParseSSHEd25519PublicKey(line string) (edPub []byte, fingerprint string, comment string, err error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return nil, "", "", errors.New("expected ssh-ed25519 public key")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, "", "", fmt.Errorf("decode ssh-ed25519 public key: %w", err)
	}
	r := blob
	keyType, r, err := readSSHString(r)
	if err != nil || string(keyType) != "ssh-ed25519" {
		return nil, "", "", errors.New("invalid ssh-ed25519 key blob")
	}
	pub, _, err := readSSHString(r)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, "", "", errors.New("invalid ed25519 public key size in SSH blob")
	}
	fpSum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(fpSum[:])
	if len(fields) >= 3 {
		comment = strings.Join(fields[2:], " ")
	}
	return pub, fp, comment, nil
}

// ParseOpenSSHEd25519PrivateKey parses an unencrypted OpenSSH Ed25519 private key PEM
// ("-----BEGIN OPENSSH PRIVATE KEY-----") and returns the 32-byte seed and SHA256 fingerprint.
func ParseOpenSSHEd25519PrivateKey(pemData []byte) (seed []byte, fingerprint string, err error) {
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return nil, "", errors.New("not an OpenSSH private key PEM")
	}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(block.Bytes, []byte(magic)) {
		return nil, "", errors.New("invalid OpenSSH private key magic")
	}
	r := block.Bytes[len(magic):]

	cipherName, r, err := readSSHString(r)
	if err != nil {
		return nil, "", err
	}
	kdfName, r, err := readSSHString(r)
	if err != nil {
		return nil, "", err
	}
	_, r, err = readSSHString(r) // kdfOptions
	if err != nil {
		return nil, "", err
	}
	if string(cipherName) != "none" || string(kdfName) != "none" {
		return nil, "", fmt.Errorf("encrypted SSH private key (cipher=%s); use an unencrypted deploy key or set GVC_KEY", string(cipherName))
	}
	if len(r) < 4 {
		return nil, "", errors.New("truncated OpenSSH key")
	}
	numKeys := binary.BigEndian.Uint32(r[:4])
	r = r[4:]
	if numKeys < 1 {
		return nil, "", errors.New("OpenSSH file contains no keys")
	}
	pubBlob, r, err := readSSHString(r)
	if err != nil {
		return nil, "", err
	}
	privBlock, _, err := readSSHString(r)
	if err != nil {
		return nil, "", err
	}
	if len(privBlock) < 8 {
		return nil, "", errors.New("truncated OpenSSH private section")
	}
	c1 := binary.BigEndian.Uint32(privBlock[0:4])
	c2 := binary.BigEndian.Uint32(privBlock[4:8])
	if c1 != c2 {
		return nil, "", errors.New("OpenSSH private key checkint mismatch")
	}
	pr := privBlock[8:]
	keyType, pr, err := readSSHString(pr)
	if err != nil || string(keyType) != "ssh-ed25519" {
		return nil, "", fmt.Errorf("unsupported SSH private key type %q (supported: ssh-ed25519)", string(keyType))
	}
	_, pr, err = readSSHString(pr) // pub
	if err != nil {
		return nil, "", err
	}
	privBytes, _, err := readSSHString(pr)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return nil, "", errors.New("invalid ed25519 private key length")
	}
	fpSum := sha256.Sum256(pubBlob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(fpSum[:])
	outSeed := make([]byte, ed25519.SeedSize)
	copy(outSeed, privBytes[:ed25519.SeedSize])
	return outSeed, fp, nil
}

func readSSHString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated SSH length prefix")
	}
	n := binary.BigEndian.Uint32(b[:4])
	b = b[4:]
	if uint32(len(b)) < n {
		return nil, nil, errors.New("truncated SSH string payload")
	}
	return b[:n], b[n:], nil
}
