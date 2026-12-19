# Contributing to gvc

Thank you for your interest in contributing to **gvc**!

## Design Principles

1. **Zero external Go dependencies**: `gvc` builds strictly with the Go standard library so it remains fast to compile, easy to audit, and trivial to distribute as a single static binary. Please avoid adding third-party `go.mod` dependencies unless there is a compelling reason discussed in an issue first.
2. **Stable content-addressed storage protocol**: Any change to `.gvc` pointer parsing/writing, `.dir` manifest serialization, or `files/md5/<2>/<30>` object layout must preserve deterministic MD5 hashing and backwards-compatible reads.
3. **Vendor-neutral authentication**: Never hardcode proprietary secret managers or organization-specific services. Integrate external secret providers via the standard `credential_helper` protocol in [docs/protocol.md](docs/protocol.md).

## Development Workflow

```sh
# Format code
make fmt

# Static analysis
make vet

# Run full test suite with race detector
make test

# Build binary
make build
```

## Pull Requests

- Keep commits focused and well-tested.
- Add unit tests for new behavior (use `net/http/httptest` for remote storage tests — tests must pass completely offline).
- Ensure `make fmt && make vet && make test` passes with zero warnings.
