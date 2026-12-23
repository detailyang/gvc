# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2026-12-23

### Fixed
- `gvc auth unlock --server` now omits the hardcoded `action="/"` on the unlock form so submissions stay on the current URL behind subpath reverse proxies (e.g. `/proxy/8787/`).
- `gvc auth unlock --server` now enforces a failed-attempt limit (default 10), returning HTTP `429` and shutting down after repeated invalid passwords.

## [0.4.0] - 2026-12-23

### Added
- `gvc auth unlock --server` (with `--listen` and `--timeout`) to start a temporary one-time local HTTP unlock page for headless or cloud browser environments without interactive stdin/TTY, featuring CSRF protection, strict no-cache/framing headers, retry on invalid password, and automatic shutdown after caching the key.

### Changed
- Cloud GC (`gvc gc --cloud`) no longer aborts when a preserved `.dir` manifest is missing from both the local cache and the remote. It warns for every such pointer, keeps the manifest hash, skips enumerating members that can no longer be read, and continues so remaining referenced objects stay protected. Member objects of a lost manifest become deletion candidates and are listed by `--dry`. Local-only `gvc gc` still refuses when a preserved manifest is missing from the cache, and now reports every missing manifest instead of stopping at the first.

### Fixed
- Google Drive object lookup now returns folder/API errors instead of treating them as absence, so cloud GC aborts rather than dropping live members from the keep set after a transient Drive failure.
- Cloud GC prints lost-manifest warnings before deleting objects, including when a later cache or remote operation fails.
- First `gvc push` to a Google Drive remote whose optional subpath does not exist yet treats that confirmed missing path as object absence, so `Put` can create the subpath. Actual Drive/API lookup failures still abort.
- Google Drive `WalkObjects` and `Delete` now also treat a confirmed missing optional subpath as empty/no-op instead of failing, while continuing to propagate real Drive API errors.
- `gvc auth unlock` now accepts global flags (such as `-C`) placed after the subcommand.

## [0.3.0] - 2026-12-23

### Added
- `gvc remove` (`rm`) command to untrack `*.gvc` pointer files, clean adjacent `.gitignore` entries, and optionally delete materialized workspace outputs via `--outs` without mutating cache or remote objects.
- Remote/cloud garbage collection (`gvc gc --cloud`) across Google Drive, S3/R2, and local directory remotes, with `WalkObjects` and `Delete` backend support covering both canonical (`files/md5/<2>/<30>[.dir]`) and legacy (`<2>/<30>[.dir]`) layouts.
- Git-aware GC retention scopes (`--workspace`, `--all-branches`, `--all-tags`, `--all-commits`), remote `.dir` manifest fallback for historical pointers, mandatory `--force` safety guard for live remote deletion, and sibling Git worktree preservation when using a shared `GVC_CACHE_DIR`.

## [0.2.0] - 2026-12-20

### Changed
- Standardized exclusively on `gvc` naming across packages (`internal/gvc`), pointer files (`*.gvc`), environment variables (`GVC_*`), CLI output, tests, and documentation while keeping the content-addressed `files/md5/<2>/<30>[.dir]` object layout.
- Removed legacy environment variable aliases and standardized all pointer files on `*.gvc`.

## [0.1.0] - 2026-12-20

### Added
- Pure-Go, zero-dependency CLI using `.gvc/` for repository config, local cache, and sealed credentials, with `*.gvc` pointer files and content-addressed `files/md5/<2>/<30>[.dir]` storage.
- Interactive `gvc init` provider wizard (`gdrive://`, `s3://`, local directory, or none) with Google Drive folder URL auto-normalization.
- Project-embedded encrypted credentials (`.gvc/credentials.enc`) using AES-256-GCM envelope encryption, PBKDF2-HMAC-SHA256 passphrases, HKDF-SHA256 CI master keys (`gvc-key-...`), and optional X25519 SSH key wrapping.
- Password-first developer UX: `gvc auth seal`, once-only inline TTY unlock on `gvc pull`/`push`, `gvc auth unlock`, `gvc auth export`, `gvc auth grant`, `gvc auth recipients`, and CI fail-fast with `GVC_PASSWORD` / `GVC_KEY` / `GVC_SSH_KEY`.
- Google Drive (`gdrive://`) API v3 backend with multipart and resumable uploads, Shared Drive support, and automatic rate-limit retry/backoff.
- S3-compatible (`s3://`) backend with pure-Go AWS Signature Version 4 signing and multipart uploads (AWS S3, Cloudflare R2, MinIO), plus local directory remote backend.
- Integrity and maintenance tooling: copy-by-default immutable (`0444`) cache with opt-in hardlinks, checkout path-traversal protection, `gvc fsck [--cloud]`, and `gvc gc [--dry]`.
- Automatic proxy resolution (`--proxy`, `GVC_PROXY`, `HTTPS_PROXY`/`HTTP_PROXY`, macOS `scutil --proxy`) with pre-flight reachability probing.
- Comprehensive unit and end-to-end (`e2e/`) test suite covering local, S3, sealed credentials, CI fail-fast, credential helpers, shared caches, and integrity checks.
