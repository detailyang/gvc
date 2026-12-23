package remote

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/detailyang/gvc/internal/auth"
	"github.com/detailyang/gvc/internal/gvc"
)

// Object describes one content-addressed object stored on a remote backend.
type Object struct {
	Hash string // "<32-hex>" or "<32-hex>.dir"
	Size int64  // byte size when reported by the backend, 0 if unknown
}

// Backend is the storage protocol interface shared by Google Drive, S3/R2, and local remotes.
// All hashes follow the CAS format: "<32-hex>" or "<32-hex>.dir".
type Backend interface {
	Scheme() string
	URL() string
	AuthSource() string
	Check(ctx context.Context) error
	Exists(ctx context.Context, hash string) (bool, error)
	Get(ctx context.Context, hash string) (io.ReadCloser, error)
	Put(ctx context.Context, hash string, srcPath string) error
	List(ctx context.Context) ([]string, error)
	WalkObjects(ctx context.Context, fn func(Object) error) error
	Delete(ctx context.Context, hash string) error
}

// Open instantiates the appropriate remote backend (gdrive:// or s3://) for rc.
func Open(ctx context.Context, rc *gvc.RemoteConfig, httpClient *http.Client) (Backend, error) {
	rawURL := strings.TrimSpace(rc.URL)
	switch {
	case strings.HasPrefix(rawURL, "gdrive://"):
		creds, err := auth.ResolveGDrive(ctx, rc)
		if err != nil {
			return nil, err
		}
		return NewGDrive(rawURL, creds, httpClient)
	case strings.HasPrefix(rawURL, "s3://"):
		creds, err := auth.ResolveS3(ctx, rc)
		if err != nil {
			return nil, err
		}
		return NewS3(rawURL, creds, httpClient)
	case IsLocalURL(rawURL):
		return NewLocal(rawURL, rc.RepoRoot)
	default:
		return nil, fmt.Errorf("unsupported remote URL %q (supported: gdrive://, s3://, local directory path)", rawURL)
	}
}

// casObjectPath returns the canonical relative object path: files/md5/<2>/<30>[.dir].
func casObjectPath(hash string) (prefix, name string, err error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return clean[:2], clean[2:], nil
}

// parseCASRelativeKey extracts a CAS object hash from a remote-relative path
// in either canonical (files/md5/<2>/<30>[.dir]) or legacy (<2>/<30>[.dir]) layout.
func parseCASRelativeKey(rel string) (string, bool) {
	clean := strings.Trim(strings.ReplaceAll(rel, "\\", "/"), "/")
	if clean == "" {
		return "", false
	}
	parts := strings.Split(clean, "/")
	var prefix, name string
	switch {
	case len(parts) == 4 && parts[0] == "files" && parts[1] == "md5":
		prefix, name = parts[2], parts[3]
	case len(parts) == 2:
		prefix, name = parts[0], parts[1]
	default:
		return "", false
	}
	if len(prefix) != 2 || !isHexString(prefix) {
		return "", false
	}
	base := strings.TrimSuffix(name, ".dir")
	if len(base) != 30 || !isHexString(base) {
		return "", false
	}
	return prefix + name, true
}

func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}
