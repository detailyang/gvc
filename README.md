# gvc

[![CI](https://github.com/detailyang/gvc/actions/workflows/ci.yml/badge.svg)](https://github.com/detailyang/gvc/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/detailyang/gvc)](https://github.com/detailyang/gvc/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.24%2B-00ADD8.svg)](go.mod)

**gvc** is a fast, single-binary, zero-dependency Go CLI for versioning large files and datasets alongside Git — without a Python runtime, virtualenv overhead, or per-machine OAuth ceremony.

- **Clean content-addressed storage**: Uses `.gvc/` for repository config, local cache, and sealed credentials, `*.gvc` YAML pointer files, deterministic `.dir` manifests, and `files/md5/<2>/<30>` object storage across all remotes.
- **Zero external Go dependencies**: Built strictly on the Go standard library (pure-Go Google Drive v3 client, RS256 Service Account JWT signer, AWS Signature Version 4 S3 client, and YAML/INI parsers). Compiles cleanly offline into a single static binary.
- **Pluggable, vendor-neutral auth**: Supports standard environment variables, Google Service Accounts (`GOOGLE_APPLICATION_CREDENTIALS`), Google ADC, AWS shared credentials (`~/.aws/credentials`), and a Git-style external `credential_helper` protocol so any secret manager (1Password, Bitwarden, HashiCorp Vault, `pass`, AWS SSO, or a custom script) works out of the box.
- **Focused remote backends**: First-class **Google Drive** (`gdrive://`, multipart + resumable uploads, Shared Drives), **S3-compatible object storage** (`s3://` for AWS S3, Cloudflare R2, MinIO), and **local directories** (`/mnt/nas/store`, `./store`, `file://`, `local://`) for NAS/offline storage.
- **Proxy-aware by default**: Resolves `--proxy` → `GVC_PROXY` → `HTTPS_PROXY` / `HTTP_PROXY` → macOS system proxy (`scutil --proxy`), with fail-fast reachability probing before transferring.
- **Cross-worktree CAS cache**: Set `GVC_CACHE_DIR` to share one content-addressed cache across Git worktrees. `checkout` copies by default and verifies MD5 while streaming, so cache objects stay read-only (`0444`) and cannot be corrupted by workspace edits; opt into hardlinks with `[cache] type = hardlink` or `GVC_CACHE_TYPE=hardlink`.
- **Integrity tooling**: `gvc fsck` recomputes MD5s for every referenced object, `gvc gc` prunes unreferenced cache objects, and `gvc status` reports `missing=` counts for partial caches/remotes. `gvc pull` automatically heals corrupt cache objects by re-fetching them.

## Install

### From source (Go 1.24+)

```sh
go install github.com/detailyang/gvc/cmd/gvc@latest
```

Or build locally:

```sh
make build
# outputs ./bin/gvc
```

## Quick Start

### Existing repository

In any repository with `.gvc/config` and `*.gvc` pointer files:

```sh
# 1. Verify repository, remote, and proxy diagnostics
gvc doctor

# 2. Verify remote connectivity and active auth source (read-only)
gvc check

# 3. Pull or push specific targets
gvc pull path/to/dataset.gvc
gvc add path/to/new-assets
gvc push path/to/new-assets.gvc

# 4. Compare local cache against remote
gvc status --cloud path/to/dataset.gvc
```

### New repository (two commands, start to finish)

```sh
# 1. Initialize
# On a terminal, plain `gvc init` prompts for the storage provider:
#   1) Google Drive  2) S3 / R2  3) Local directory / NAS  4) Skip remote
gvc init
# Scripted prompts (skip the menu, still ask for provider details):
gvc init --provider gdrive     # prompts for folder link + remote name
gvc init --provider s3         # prompts for bucket URL, endpoint, region, remote name
gvc init --provider local      # prompts for directory + remote name
# Non-interactive with a URL (Google Drive folder link, s3://, or local path):
gvc init https://drive.google.com/drive/folders/<folder_id>
gvc init /mnt/nas/gvc-store

# 2. Authenticate once per machine (Google Drive or S3; skipped for local remotes)
gvc auth login gdrive --service-account /path/to/sa.json
# or OAuth2 browser login with your Google Cloud client_secret.json:
# gvc auth login gdrive --client-secret-file client_secret.json
# or S3 / Cloudflare R2:
# gvc init s3://my-bucket/assets --endpoint-url https://<account>.r2.cloudflarestorage.com --region auto
# gvc auth login s3
# or seal credentials into the repo for teammates/CI:
# gvc auth seal --from-file /path/to/creds.json

gvc add assets/
gvc push assets.gvc

# Verify integrity locally and against the remote
gvc status data/segments.gvc --cloud
gvc fsck --cloud
gvc gc --dry
```

`gvc auth seal` needs a configured remote first, because the remote scheme (gdrive/s3) decides what gets sealed; run `gvc init` first or pick the remote with `-r <name>`.

Flags and targets may be interleaved in any order (`gvc push assets.gvc -j 8`, `gvc init s3://bucket --endpoint-url ... --region ...`).

`gvc add` refuses to add the repository root, files outside the repository, or anything inside `.git`/`.gvc`; adding a directory skips that metadata automatically.

## Authentication (Zero-Init on New Machines & CI)

`gvc` solves the "new machine / CI re-initialization" problem by storing **encrypted, Git-committable credentials directly inside your repository** at `.gvc/credentials.enc` (AES-256-GCM envelope encryption, PBKDF2-HMAC-SHA256 / HKDF-SHA256 / optional X25519 SSH wrapping, zero external dependencies).

### Recommended Workflow: `.gvc/credentials.enc`

**1. Seal once in your repository (password-first, cached automatically on your current machine):**

```sh
gvc auth seal --from-file /path/to/gdrive-or-s3-creds.json
# Prompts once to set a memorable repository password (no echo)
# Writes .gvc/credentials.enc (safe to commit to Git) and caches the unlock key locally
git add .gvc/config .gvc/credentials.enc && git commit -m "chore: add sealed gvc credentials"
```

*(Prefer a random machine key for CI? Pass `--generate-key` to mint a `gvc-key-...` secret, or `--ssh ~/.ssh/id_ed25519.pub` if you want optional SSH auto-unlock.)*

**2. On a brand-new developer machine (no SSH keys, no OAuth, no pre-setup):**

```sh
git clone https://github.com/org/repo.git && cd repo
gvc pull
# Password for .gvc/credentials.enc: ••••••••   (prompts ONCE inline, cached at ~/.config/gvc/keys/)
# Immediately pulls your assets — never prompts again on this machine.
```

Don't want to type a password? On an already-unlocked machine run `gvc auth export` to get a one-line copy-paste unlock command for the new machine.

In headless cloud sandboxes without interactive stdin/TTY (where only a browser port-forward is available), run:

```sh
gvc auth unlock --server --listen 0.0.0.0:8787
# Opens a one-time web unlock page; caches the key locally and exits after a valid unlock
```

**3. In CI (GitHub Actions / GitLab CI / Docker — one secret, zero prompts, zero temp files):**

```yaml
- name: Pull versioned assets
  env:
    GVC_PASSWORD: ${{ secrets.GVC_PASSWORD }}   # or GVC_KEY if using --generate-key
  run: gvc pull
```

`gvc` detects CI environments (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `CIRCLECI`, `GVC_NON_INTERACTIVE`) and non-TTY stdin automatically, failing fast if no secret is configured rather than hanging on a prompt.

### Resolution Order

#### Google Drive (`gdrive://`)
1. `GVC_GDRIVE_ACCESS_TOKEN` / `GDRIVE_CREDENTIALS_DATA` / `GOOGLE_APPLICATION_CREDENTIALS` / `GVC_GDRIVE_REFRESH_TOKEN`
2. **`.gvc/credentials.enc`** (unlocked automatically via `GVC_KEY`, `GVC_PASSWORD`, `GVC_SSH_KEY`, local cached key, `~/.ssh/id_ed25519`, or a once-only inline TTY prompt)
3. External `credential_helper` (`remote.credential_helper`, `[core] credential_helper`, or `GVC_CREDENTIAL_HELPER`)
4. Google ADC (`~/.config/gcloud/application_default_credentials.json`) or local `~/.config/gvc/gdrive/<profile>.json`

#### S3 / Cloudflare R2 / MinIO (`s3://`)
1. `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ optional `AWS_SESSION_TOKEN`, `AWS_ENDPOINT_URL`, `AWS_REGION`)
2. **`.gvc/credentials.enc`** (unlocked automatically via `GVC_KEY`, `GVC_PASSWORD`, `GVC_SSH_KEY`, local cached key, `~/.ssh/id_ed25519`, or a once-only inline TTY prompt)
3. External `credential_helper`
4. `~/.aws/credentials` or local `~/.config/gvc/s3/<profile>.json`
5. Remote config fields (`access_key_id`, `secret_access_key`, `endpointurl`, `region`)

### External `credential_helper` Protocol (v1)

Any command that prints a JSON credential object to `stdout` can be used as a `credential_helper` — either globally via `GVC_CREDENTIAL_HELPER` or per-remote in `.gvc/config` / `~/.config/gvc/config`:

```ini
['remote "assets"']
    url = gdrive://1a2b3c4d5e6f
    credential_helper = op read "op://Team/GDrive-Assets/credentials.json"
```

`gvc` passes the following environment variables to the helper process:

| Variable | Description |
| --- | --- |
| `GVC_PROTOCOL_VERSION` | Always `1` |
| `GVC_REMOTE_NAME` | Remote name from config (e.g. `assets`) |
| `GVC_REMOTE_URL` | Full remote URL (e.g. `gdrive://...` or `s3://...`) |
| `GVC_REMOTE_SCHEME` | Storage scheme (`gdrive` or `s3`) |

See [docs/protocol.md](docs/protocol.md) for the exact JSON schemas and storage format specification.

## CLI Reference

```text
gvc [global flags] <command> [args...]

Commands:
  init [remote-url]          Initialize .gvc/ (gdrive://, Drive URL, s3://, or local directory)
  add <path>...              Hash files/dirs into CAS cache and write .gvc pointers
  remove [--outs] <target>   Untrack .gvc pointers and clean .gitignore (alias: rm)
  push [target.gvc...]       Upload tracked objects to remote (gdrive://, s3://, local)
  pull [target.gvc...]       Fetch objects from remote and checkout to workspace
  fetch [target.gvc...]      Download objects into local cache without checkout
  checkout [target.gvc...]   Materialize cached objects into workspace
  status [--cloud] [target]  Show cache/remote sync state (adds missing=N counts)
  fsck [--cloud] [target]    Recompute MD5 of every referenced object; fail on missing/corrupt
  gc [options] [target]      Prune unreferenced cache and optional --cloud remote objects
                             (--dry, --cloud, --workspace, --all-branches, --all-tags,
                              --all-commits, --force). Cloud GC warns and continues when a
                             preserved `.dir` manifest is missing locally and on the remote.
  check                      Verify remote connectivity and auth (read-only)
  list-url [remote://name]   List top-level entries on the remote
  remote <list|add>          List or configure remotes
  doctor                     Show repo, cache, remote, and proxy diagnostics
  version                    Print version
```

## Integrity, GC, and Local Remotes

- **Integrity chain**: cache objects are written `0444`, `checkout` copies and verifies MD5 while streaming, `push` verifies every object before uploading, and directory manifests are always uploaded after their member objects. `gvc fsck` recomputes the full MD5 of every referenced object (add `--cloud` to also check remote presence), and `gvc status` expands `.dir` manifests so a partially missing cache/remote reports `missing=N` / `missing_remote=N` instead of a false `true`.
- **Self-healing pull**: if a local cache object is corrupt, `gvc pull` drops it and re-fetches it from the remote once; `gvc fsck` then confirms a clean cache.
- **GC & Remove**: `gvc remove [--outs] <target.gvc>` untracks a pointer and cleans `.gitignore` without touching cached or remote objects. `gvc gc --dry` lists unreferenced objects in the local cache (both canonical `files/md5/...` and legacy `<2>/<30>` layouts); `gvc gc` deletes them and preserves sibling Git worktrees when `GVC_CACHE_DIR` is shared. Pass `--cloud` to also prune remote objects (Google Drive, S3/R2, or local remotes): cloud GC requires an explicit retention scope (`--workspace`, `--all-branches`, `--all-tags`, and/or `--all-commits`) and requires `--force` when not using `--dry`. Cloud GC fetches a preserved `.dir` manifest from the remote when it is missing from the local cache. If that manifest is also absent on the remote, GC warns for every such pointer, keeps the manifest hash, skips enumerating its members, and continues; those members are unreachable through any readable manifest and appear in the dry-run deletion list if they still exist. Those warnings are printed before any deletion, including when a later listing or delete fails. A remote lookup error aborts GC instead of being treated as a missing manifest. Local-only `gvc gc` does not consult the remote and still refuses, listing every manifest missing from the cache (run `gvc fetch` first, or preview with `gvc gc --cloud --dry`).
- **Local / NAS remotes**: `gvc init /mnt/nas/store`, `gvc remote add -d nas /mnt/nas/store`, `local://./store`, or `file:///mnt/nas/store`. Objects land in the canonical CAS layout (`files/md5/<2>/<30>[.dir]`), written `0444` and verified on push, so a plain mounted disk is a first-class remote. Relative paths resolve against the repository root.
- **checkout mode**: copy (default) keeps cache objects read-only and verifiable; `[cache] type = hardlink` or `GVC_CACHE_TYPE=hardlink` enables zero-copy hardlinks, with the trade-off that workspace edits/chmods mutate the shared cache inode.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

[Apache-2.0](LICENSE)
