# gvc

**gvc** is a fast, single-binary, zero-dependency Go implementation of the core asset versioning layer of [DVC](https://dvc.org/) — built as a drop-in replacement for teams who want versioned large files in Git without a Python runtime, virtualenv overhead, or per-machine OAuth ceremony.

- **100% DVC 3.x storage protocol compatible**: Reads and writes standard `.dvc/config`, `.dvc` pointer files, `.dir` manifests (bit-for-bit identical MD5), and `files/md5/<2>/<30>` cache/remote layouts. Switch existing DVC repositories to `gvc` without re-uploading a single byte.
- **Zero external Go dependencies**: Built strictly on the Go standard library (pure-Go Google Drive v3 client, RS256 Service Account JWT signer, AWS Signature Version 4 S3 client, and DVC YAML/INI parsers). Compiles cleanly offline into a single static binary.
- **Pluggable, vendor-neutral auth**: Supports standard environment variables, Google Service Accounts (`GOOGLE_APPLICATION_CREDENTIALS`), Google ADC, AWS shared credentials (`~/.aws/credentials`), and a Git-style external `credential_helper` protocol so any secret manager (1Password, Bitwarden, HashiCorp Vault, `pass`, AWS SSO, or a custom script) works out of the box.
- **Focused remote backends**: First-class **Google Drive** (`gdrive://`, multipart + resumable uploads, Shared Drives) and **S3-compatible object storage** (`s3://` for AWS S3, Cloudflare R2, MinIO).
- **Proxy-aware by default**: Resolves `--proxy` → `GVC_PROXY` / `DVC_PROXY` → `HTTPS_PROXY` / `HTTP_PROXY` → macOS system proxy (`scutil --proxy`), with fail-fast reachability probing before transferring.
- **Cross-worktree CAS cache**: Set `GVC_CACHE_DIR` to share one content-addressed cache across Git worktrees with hardlink zero-copy checkouts.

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

### Existing DVC repository (zero migration)

In any existing DVC 3.x repository with `.dvc/config` and `*.dvc` files:

```sh
# 1. Verify repository, remote, and proxy diagnostics
gvc doctor

# 2. Verify remote connectivity and active auth source (read-only)
gvc check

# 3. Pull or push specific targets (identical syntax to DVC)
gvc pull path/to/dataset.dvc
gvc add path/to/new-assets
gvc push path/to/new-assets.dvc

# 4. Compare local cache against remote
gvc status --cloud path/to/dataset.dvc
```

### New repository (two commands, start to finish)

```sh
# 1. Initialize with a Google Drive folder link (or gdrive://<id> / s3://<bucket>)
gvc init https://drive.google.com/drive/folders/<folder_id>

# 2. Authenticate once per machine (Google Drive or S3)
gvc auth login gdrive --service-account /path/to/sa.json
# or OAuth2 browser login with your Google Cloud client_secret.json:
# gvc auth login gdrive --client-secret-file client_secret.json
# or S3 / Cloudflare R2:
# gvc init s3://my-bucket/assets --endpoint-url https://<account>.r2.cloudflarestorage.com --region auto
# gvc auth login s3

gvc add assets/
gvc push assets.dvc
```

## Authentication (Zero-Init on New Machines & CI)

`gvc` solves the "new machine / CI re-initialization" problem by storing **encrypted, Git-committable credentials directly inside your repository** at `.gvc/credentials.enc` (AES-256-GCM envelope encryption, PBKDF2-HMAC-SHA256 / HKDF-SHA256 / optional X25519 SSH wrapping, zero external dependencies).

### Recommended Workflow: `.gvc/credentials.enc`

**1. Seal once in your repository (password-first, cached automatically on your current machine):**

```sh
gvc auth seal --from-file /path/to/gdrive-or-s3-creds.json
# Prompts once to set a memorable repository password (no echo)
# Writes .gvc/credentials.enc (safe to commit to Git) and caches the unlock key locally
git add .dvc/config .gvc/credentials.enc && git commit -m "chore: add sealed gvc credentials"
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

Any command that prints a JSON credential object to `stdout` can be used as a `credential_helper` — either globally via `GVC_CREDENTIAL_HELPER` or per-remote in `.dvc/config` / `~/.config/gvc/config`:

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

See [docs/protocol.md](docs/protocol.md) for the exact JSON schemas and DVC 3.x storage format specification.

## CLI Reference

```text
gvc [global flags] <command> [args...]

Commands:
  init                       Initialize a DVC-compatible repository (.dvc/)
  add <path>...              Hash files/dirs into CAS cache and write .dvc pointers
  push [target.dvc...]       Upload tracked objects to remote (gdrive:// or s3://)
  pull [target.dvc...]       Fetch objects from remote and checkout to workspace
  fetch [target.dvc...]      Download objects into local cache without checkout
  checkout [target.dvc...]   Materialize cached objects into workspace
  status [--cloud] [target]  Show cache and optional remote sync status
  check                      Verify remote connectivity and auth (read-only)
  list-url [remote://name]   List top-level entries on the remote
  remote <list|add>          List or configure remotes
  doctor                     Show repo, cache, remote, and proxy diagnostics
  version                    Print version
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

[Apache-2.0](LICENSE)
