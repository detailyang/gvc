# gvc Protocol Specification

This document specifies the storage layout, metadata formats, and external `credential_helper` contract implemented by `gvc`.

## 1. Content-Addressed Storage Protocol

`gvc` stores tracked files and directory manifests in a deterministic, content-addressed MD5 layout shared across local caches and remote backends.

### 1.1 Object Addressing (Local Cache & Remotes)

All content-addressed objects use MD5 hashes:

- **Single file**: `<32-hex>` stored at `files/md5/<first-2-hex>/<remaining-30-hex>`
- **Directory manifest**: `<32-hex>.dir` stored at `files/md5/<first-2-hex>/<remaining-30-hex>.dir`

When reading from a remote, `gvc` checks the canonical layout (`files/md5/<2>/<30>[.dir]`) first and transparently falls back to the legacy flat layout (`<2>/<30>[.dir]`) if not found. All writes use the canonical layout.

### 1.2 Directory Manifest (`.dir`) Serialization

Directory manifests are serialized deterministically so the manifest MD5 is identical across platforms:

- JSON array of objects, sorted ascending by `relpath` (POSIX `/` separators)
- Keys ordered alphabetically (`"md5"`, then `"relpath"`)
- Separators: `", "` between elements/fields, `": "` between keys and values (matching Python `json.dumps(..., sort_keys=True)`)
- **No trailing newline**

Example:

```json
[{"md5": "d0bbd57123d0be3bea0155871b02b542", "relpath": "a.bin"}, {"md5": "44e8a855bb2b246c57905e0391935141", "relpath": "sub/b.bin"}]
```

### 1.3 Pointer Files (`*.gvc`)

```yaml
outs:
- md5: 693ea35ee1b959b5f7e260d593e12fbf.dir
  size: 36219275
  nfiles: 5
  hash: md5
  path: release
```

### 1.4 Configuration Precedence

Configuration files are merged in ascending precedence order:

1. `~/.config/gvc/config` (user global)
2. `.gvc/config` (repository shared)
3. `.gvc/config.local` (machine-local, gitignored)

### 1.5 Local Remotes (`local://`, `file://`, plain paths)

A local directory remote uses the same relative layout as cloud remotes:
`<root>/files/md5/<2>/<30>[.dir]` (plus legacy `<root>/<2>/<30>[.dir]` reads).
Objects are verified against their hash on `push`, written via a temp file and
committed `0444`. Accepted URL forms: absolute path, `./` or `../` relative
path (resolved against the repository root), `~/` path, `file://<path>`,
`local://<path>`. No proxy or credentials are used for local remotes.

### 1.6 Cache Safety and Integrity

- Cache objects are immutable and stored `0444` in both the 3.x and legacy layouts.
- `checkout` defaults to copy (never hardlink) and verifies the MD5 of each
  object while streaming it to the workspace, so a corrupt cache object is
  reported instead of materialized. Hardlink checkouts require
  `[cache] type = hardlink` / `GVC_CACHE_TYPE=hardlink` and share the cache inode.
- `status` expands `.dir` manifests and reports missing member counts
  (`missing=`, `missing_remote=`); `fsck` recomputes full MD5s for every
  referenced object; `gc` removes unreferenced cache objects and (with
  `--cloud`, an explicit scope flag such as `--workspace`/`--all-branches`/`--all-tags`/`--all-commits`,
  and `--force`) prunes unreferenced remote objects across Google Drive, S3/R2, and local remotes.
  Cloud GC reads a missing local `.dir` manifest from the remote when possible. If the
  manifest is absent locally and on the remote, GC warns, keeps the manifest hash, and
  cannot preserve that directory's members; those members are treated as unreferenced.
  Warnings are emitted before deletion. A remote lookup error aborts GC; only a
  successful negative existence check counts as absence. A confirmed missing
  Google Drive subpath is object absence for `Exists`, so the first push can
  create that path; Drive/API failures are still errors.
  Local-only GC still requires every preserved manifest to be present in the cache.
- Pointer `path` values and `.dir` manifest `relpath` values are untrusted:
  `checkout` rejects absolute paths and any path that escapes the repository
  (`..`), and `add` refuses to add the repository root or paths outside it.
- `push` verifies each object's MD5 before uploading and uploads leaf objects
  before the `.dir` manifests that reference them.

## 2. External `credential_helper` Protocol (v1)

To keep `gvc` completely vendor-neutral, any secret manager or custom script can supply credentials by printing a JSON object to `stdout` and exiting with status `0`.

### 2.1 Environment Variables Provided by `gvc`

- `GVC_PROTOCOL_VERSION=1`
- `GVC_REMOTE_NAME=<name>`
- `GVC_REMOTE_URL=<url>`
- `GVC_REMOTE_SCHEME=gdrive|s3`

### 2.2 Google Drive (`gdrive://`) JSON Output

Any of the following three shapes is accepted:

**Direct short-lived access token:**

```json
{
  "access_token": "example-access-token",
  "expires_at": "2026-12-19T12:00:00Z"
}
```

**Google Service Account key:**

```json
{
  "type": "service_account",
  "client_email": "bot@project.iam.gserviceaccount.com",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
  "token_uri": "https://oauth2.googleapis.com/token"
}
```

**OAuth2 refresh credentials:**

```json
{
  "client_id": "123456.apps.googleusercontent.com",
  "client_secret": "GOCSPX-...",
  "refresh_token": "1//..."
}
```

### 2.3 S3-Compatible Storage (`s3://`) JSON Output

```json
{
  "access_key_id": "AKIA...",
  "secret_access_key": "...",
  "session_token": "",
  "endpoint_url": "https://<account>.r2.cloudflarestorage.com",
  "region": "auto"
}
```

(`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, and `endpointurl` aliases are also accepted.)
