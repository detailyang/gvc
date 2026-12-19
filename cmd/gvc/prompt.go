package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/detailyang/gvc/internal/dvc"
	"github.com/detailyang/gvc/internal/remote"
)

type prompter struct {
	r *bufio.Reader
	w io.Writer
}

func newPrompter() *prompter {
	return &prompter{r: bufio.NewReader(os.Stdin), w: os.Stdout}
}

// stdinIsTTY reports whether stdin is an interactive terminal. os.ModeCharDevice
// alone is not enough: /dev/null is also a character device, so scripts with
// stdin redirected to /dev/null would be mistaken for a terminal. We resolve
// the fd symlink (Linux /proc, macOS /dev/fd) and reject /dev/null.
func stdinIsTTY() bool {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	fd := strconv.Itoa(int(os.Stdin.Fd()))
	for _, link := range []string{"/dev/fd/" + fd, "/proc/self/fd/" + fd} {
		if target, err := os.Readlink(link); err == nil {
			return target != os.DevNull
		}
	}
	return true
}

func (p *prompter) line(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(p.w, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(p.w, "%s: ", label)
	}
	s, err := p.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if err != nil && strings.TrimSpace(s) == "" {
		fmt.Fprintln(p.w)
		return "", errors.New("interactive input ended early (stdin closed)")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		s = def
	}
	return s, nil
}

// promptInitRemote walks the user through choosing a storage provider and its
// connection details for `gvc init`. preset (from --provider) skips the menu.
// A nil RemoteConfig means "skip remote for now".
func promptInitRemote(defaultName, preset string) (*dvc.RemoteConfig, error) {
	p := newPrompter()
	choice := strings.TrimSpace(preset)
	if choice == "" {
		fmt.Fprintln(p.w, "Select storage provider for the default remote:")
		fmt.Fprintln(p.w, "  1) Google Drive          (gdrive://)")
		fmt.Fprintln(p.w, "  2) S3 / Cloudflare R2    (s3://)")
		fmt.Fprintln(p.w, "  3) Local directory / NAS (path)")
		fmt.Fprintln(p.w, "  4) Skip remote for now")
		c, err := p.line("Provider", "1")
		if err != nil {
			return nil, err
		}
		choice = c
	}

	switch strings.ToLower(choice) {
	case "1", "g", "gdrive", "drive", "google", "google-drive":
		link, err := p.line("Google Drive folder link or folder ID", "")
		if err != nil {
			return nil, err
		}
		if link == "" {
			return nil, errors.New("a Google Drive folder link or folder ID is required")
		}
		raw := dvc.NormalizeRemoteURL(link)
		if !strings.HasPrefix(raw, "gdrive://") {
			if strings.Contains(raw, "://") {
				return nil, fmt.Errorf("not a Google Drive folder link or folder ID: %q", link)
			}
			raw = "gdrive://" + strings.Trim(raw, "/")
		}
		if strings.TrimPrefix(raw, "gdrive://") == "" {
			return nil, fmt.Errorf("invalid Google Drive folder ID in %q", link)
		}
		name, err := p.line("Remote name", defaultName)
		if err != nil {
			return nil, err
		}
		return &dvc.RemoteConfig{Name: name, URL: raw}, nil

	case "2", "s3", "r2", "minio", "cloudflare":
		bucket, err := p.line("Bucket URL (s3://bucket[/prefix])", "")
		if err != nil {
			return nil, err
		}
		if bucket == "" {
			return nil, errors.New("an s3://bucket[/prefix] URL is required")
		}
		if !strings.HasPrefix(bucket, "s3://") {
			if strings.Contains(bucket, "://") {
				return nil, fmt.Errorf("invalid S3 URL %q (expected s3://bucket[/prefix])", bucket)
			}
			bucket = "s3://" + strings.TrimPrefix(bucket, "/")
		}
		endpoint, err := p.line("Endpoint URL (optional, e.g. R2/MinIO)", "")
		if err != nil {
			return nil, err
		}
		region, err := p.line("Region", "us-east-1")
		if err != nil {
			return nil, err
		}
		name, err := p.line("Remote name", defaultName)
		if err != nil {
			return nil, err
		}
		return &dvc.RemoteConfig{Name: name, URL: bucket, EndpointURL: endpoint, Region: region}, nil

	case "3", "local", "dir", "path", "filesystem":
		path, err := p.line("Local directory path (e.g. /mnt/nas/gvc-store, ./store)", "")
		if err != nil {
			return nil, err
		}
		if path == "" {
			return nil, errors.New("a local directory path is required")
		}
		if !remote.IsLocalURL(path) {
			if strings.Contains(path, "://") {
				return nil, fmt.Errorf("unsupported remote URL %q", path)
			}
			// Plain relative names are treated relative to the repository root.
			path = "./" + path
		}
		if !remote.IsLocalURL(path) {
			return nil, fmt.Errorf("unsupported local path %q", path)
		}
		name, err := p.line("Remote name", defaultName)
		if err != nil {
			return nil, err
		}
		return &dvc.RemoteConfig{Name: name, URL: path}, nil

	case "4", "none", "skip", "no", "n":
		return nil, nil

	default:
		return nil, fmt.Errorf("unknown provider %q (choose 1-4, or one of gdrive, s3, local, none)", choice)
	}
}

// printInitNextSteps prints provider-specific follow-up commands after init.
func printInitNextSteps(rc *dvc.RemoteConfig) {
	if rc == nil {
		return
	}
	fmt.Printf("Remote %q configured (%s).\n", rc.Name, rc.URL)
	switch {
	case strings.HasPrefix(rc.URL, "gdrive://"):
		fmt.Println("Next: gvc auth login gdrive --service-account <sa.json> (or --client-secret-file <client_secret.json>),")
		fmt.Println("      or gvc auth seal --from-file <creds.json>, then: gvc add <path> && gvc push")
	case strings.HasPrefix(rc.URL, "s3://"):
		fmt.Println("Next: gvc auth login s3 (or gvc auth seal --from-file <creds.json>), then: gvc add <path> && gvc push")
	default:
		fmt.Println("Next: gvc add <path> && gvc push")
	}
}
