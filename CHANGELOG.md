# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Pure-Go, zero-dependency implementation of the DVC 3.x storage protocol (`.dvc` pointers, `.dir` manifests, `files/md5/<2>/<30>` CAS cache & remote layout, `.dvc/config` INI parser).
- Google Drive (`gdrive://`) API v3 backend with multipart and resumable uploads, Shared Drive support, and automatic retry/backoff.
- S3-compatible (`s3://`) backend with pure-Go AWS Signature Version 4 signing and multipart uploads (AWS S3, Cloudflare R2, MinIO).
- Vendor-neutral authentication supporting Google Service Account RS256 JWT signing, direct bearer tokens, OAuth2 refresh tokens, Google ADC, AWS shared credentials (`~/.aws/credentials`), and the external `credential_helper` v1 protocol.
- Automatic proxy resolution (`--proxy`, `GVC_PROXY`/`DVC_PROXY`, `HTTPS_PROXY`/`HTTP_PROXY`, macOS `scutil --proxy`) with pre-flight reachability probing.
- CLI commands: `init`, `add`, `push`, `pull`, `fetch`, `checkout`, `status`, `check`, `list-url`, `remote`, `doctor`, `version`.
