# Security Policy

## Cryptographic Design (`.gvc/credentials.enc`)

`gvc` implements envelope encryption using only the Go standard library (`crypto/*`):

- **Payload encryption**: Random 256-bit Data Encryption Key (DEK) with **AES-256-GCM** and authenticated associated data (`gvc-credentials-v1`).
- **Passphrase wrapping**: **PBKDF2-HMAC-SHA256** (600,000 iterations, random 128-bit salt) deriving a 256-bit KEK to wrap the DEK with AES-256-GCM.
- **CI master key wrapping (`gvc-key-...`)**: **HKDF-SHA256** over 256 bits of CSPRNG entropy with a random 128-bit salt.
- **Optional SSH key wrapping**: OpenSSH Ed25519 keys converted via birational map to **X25519** ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM.
- **Local key cache**: Cached unlock keys are stored at `~/.config/gvc/keys/<hash>.key` with mode `0600` inside a `0700` directory.
- **Workspace safety**: `gvc checkout` rejects path traversal (`../`) and absolute paths in `.dir` manifests, and defaults to read-only (`0444`) cache objects with full MD5 verification.

## Reporting a Vulnerability

If you discover a security vulnerability in `gvc`, please do **not** open a public issue.

Instead, report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository. Include:

- A clear description of the issue and affected component
- Minimal reproduction steps or proof-of-concept
- Potential impact and any suggested remediation

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
