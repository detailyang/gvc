package remote

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/detailyang/gvc/internal/auth"
	"github.com/detailyang/gvc/internal/dvc"
)

// Backend is the storage protocol interface shared by Google Drive and S3/R2 remotes.
// All hashes follow DVC 3.x format: "<32-hex>" or "<32-hex>.dir".
type Backend interface {
	Scheme() string
	URL() string
	AuthSource() string
	Check(ctx context.Context) error
	Exists(ctx context.Context, hash string) (bool, error)
	Get(ctx context.Context, hash string) (io.ReadCloser, error)
	Put(ctx context.Context, hash string, srcPath string) error
	List(ctx context.Context) ([]string, error)
}

// Open instantiates the appropriate remote backend (gdrive:// or s3://) for rc.
func Open(ctx context.Context, rc *dvc.RemoteConfig, httpClient *http.Client) (Backend, error) {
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

// dvc3ObjectPath returns the DVC 3.x relative object path: files/md5/<2>/<30>[.dir].
func dvc3ObjectPath(hash string) (prefix, name string, err error) {
	clean := strings.TrimSpace(hash)
	rawHex := strings.TrimSuffix(clean, ".dir")
	if len(rawHex) != 32 {
		return "", "", fmt.Errorf("invalid md5 hash %q", hash)
	}
	return clean[:2], clean[2:], nil
}
