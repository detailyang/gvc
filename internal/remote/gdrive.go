package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/detailyang/gvc/internal/auth"
)

const (
	gdriveAPIBase           = "https://www.googleapis.com/drive/v3"
	gdriveUploadBase        = "https://www.googleapis.com/upload/drive/v3"
	gdriveTokenEndpoint     = "https://oauth2.googleapis.com/token"
	gdriveFolderMIME        = "application/vnd.google-apps.folder"
	gdriveResumableMinBytes = 5 * 1024 * 1024 // 5 MiB
	gdriveChunkBytes        = 8 * 1024 * 1024 // 8 MiB (must be multiple of 256 KiB)
)

// errGDriveSubpathNotFound means a configured optional subpath was looked up
// successfully and is not present yet. Reads treat that as object absence so
// the first push can create the path. API/network failures are different and
// must still propagate.
var errGDriveSubpathNotFound = errors.New("gdrive subpath not found")

// GDrive implements the Google Drive storage backend over Drive API v3:
//
//	gdrive://<root_folder_id>[/optional/subpath]
//
// Objects are stored at:
//
//	<root>/files/md5/<2-hex>/<30-hex>[.dir]
//
// Reads also fall back to the legacy flat layout (<root>/<2-hex>/<30-hex>) if not
// found under files/md5.
type GDrive struct {
	rawURL     string
	rootID     string
	subpath    []string
	creds      *auth.GDriveCredentials
	http       *http.Client
	apiBase    string
	uploadBase string
	tokenURL   string
	retryBase  time.Duration // backoff unit for retries; 0 means 1s (tests shrink it)

	tokenMu     sync.Mutex
	accessToken string
	tokenExpiry time.Time

	dirMu    sync.Mutex
	dirCache map[string]string // "parentID/name" -> folderID
}

// NewGDrive parses gdrive://<folder_id>[/sub/path] and constructs a Drive v3 backend.
func NewGDrive(rawURL string, creds *auth.GDriveCredentials, httpClient *http.Client) (*GDrive, error) {
	rest := strings.TrimPrefix(strings.TrimSpace(rawURL), "gdrive://")
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return nil, fmt.Errorf("invalid gdrive URL %q: missing folder ID", rawURL)
	}
	parts := strings.Split(rest, "/")
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &GDrive{
		rawURL:     rawURL,
		rootID:     parts[0],
		subpath:    parts[1:],
		creds:      creds,
		http:       httpClient,
		apiBase:    gdriveAPIBase,
		uploadBase: gdriveUploadBase,
		tokenURL:   gdriveTokenEndpoint,
		dirCache:   make(map[string]string),
	}, nil
}

func (g *GDrive) Scheme() string     { return "gdrive" }
func (g *GDrive) URL() string        { return g.rawURL }
func (g *GDrive) AuthSource() string { return g.creds.Source }

func (g *GDrive) getAccessToken(ctx context.Context) (string, error) {
	g.tokenMu.Lock()
	defer g.tokenMu.Unlock()

	if g.accessToken != "" && (g.tokenExpiry.IsZero() || time.Now().Before(g.tokenExpiry.Add(-2*time.Minute))) {
		return g.accessToken, nil
	}

	// Mode 1: Direct bearer token (from env or credential_helper)
	if g.creds.AccessToken != "" && g.creds.RefreshToken == "" && g.creds.ServiceAccount == nil {
		if !g.creds.ExpiresAt.IsZero() && time.Now().After(g.creds.ExpiresAt) {
			return "", errors.New("google drive access_token has expired")
		}
		g.accessToken = g.creds.AccessToken
		g.tokenExpiry = g.creds.ExpiresAt
		return g.accessToken, nil
	}

	// Mode 2: Google Service Account RS256 JWT assertion
	var form url.Values
	tokenURL := g.tokenURL
	if g.creds.ServiceAccount != nil {
		assertion, err := g.creds.ServiceAccount.SignJWT(auth.DefaultGDriveScope, time.Now().UTC())
		if err != nil {
			return "", err
		}
		if tokenURL == gdriveTokenEndpoint && g.creds.ServiceAccount.TokenURI != "" {
			tokenURL = g.creds.ServiceAccount.TokenURI
		}
		form = url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {assertion},
		}
	} else {
		// Mode 3: OAuth2 refresh_token exchange
		form = url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {g.creds.ClientID},
			"client_secret": {g.creds.ClientSecret},
			"refresh_token": {g.creds.RefreshToken},
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := g.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("google oauth token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("google oauth token exchange HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("invalid google oauth token response")
	}
	g.accessToken = out.AccessToken
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	g.tokenExpiry = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return g.accessToken, nil
}

func (g *GDrive) doAuthorized(ctx context.Context, buildReq func(token string) (*http.Request, error)) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			delay := time.Duration(attempt) * time.Second
			if g.retryBase > 0 {
				delay = time.Duration(attempt) * g.retryBase
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		tok, err := g.getAccessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := buildReq(tok)
		if err != nil {
			return nil, err
		}
		resp, err := g.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			_ = resp.Body.Close()
			g.tokenMu.Lock()
			g.accessToken = ""
			g.tokenMu.Unlock()
			lastErr = errors.New("google drive HTTP 401 unauthorized")
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("google drive HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
			continue
		}
		if resp.StatusCode == http.StatusForbidden {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if isGDriveRateLimit(string(msg)) {
				lastErr = fmt.Errorf("google drive HTTP 403 rate limit: %s", strings.TrimSpace(string(msg)))
				continue
			}
			// Not a rate limit: hand the 403 response back to the caller.
			resp.Body = io.NopCloser(bytes.NewReader(msg))
			resp.ContentLength = int64(len(msg))
			return resp, nil
		}
		return resp, nil
	}
	return nil, lastErr
}

// Check verifies read access to the configured root folder.
func (g *GDrive) Check(ctx context.Context) error {
	baseID, err := g.resolveBaseFolder(ctx, false)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/files/%s?fields=id,name,mimeType&supportsAllDrives=true", g.apiBase, url.PathEscape(baseID))
	resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("gdrive check HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (g *GDrive) resolveBaseFolder(ctx context.Context, create bool) (string, error) {
	cur := g.rootID
	for _, seg := range g.subpath {
		id, err := g.lookupOrCreateFolder(ctx, cur, seg, create)
		if err != nil {
			return "", err
		}
		if id == "" {
			return "", fmt.Errorf("%w: %q under %s", errGDriveSubpathNotFound, seg, cur)
		}
		cur = id
	}
	return cur, nil
}

func (g *GDrive) resolveMD5Root(ctx context.Context, create bool) (string, error) {
	base, err := g.resolveBaseFolder(ctx, create)
	if err != nil {
		return "", err
	}
	filesID, err := g.lookupOrCreateFolder(ctx, base, "files", create)
	if err != nil || filesID == "" {
		return "", err
	}
	return g.lookupOrCreateFolder(ctx, filesID, "md5", create)
}

func (g *GDrive) lookupOrCreateFolder(ctx context.Context, parentID, name string, create bool) (string, error) {
	cacheKey := parentID + "/" + name
	g.dirMu.Lock()
	if id, ok := g.dirCache[cacheKey]; ok {
		g.dirMu.Unlock()
		return id, nil
	}
	// Hold lock across lookup+create for this folder to prevent duplicate folders
	// when multiple workers upload to the same 2-hex prefix simultaneously.
	defer g.dirMu.Unlock()

	id, err := g.findChild(ctx, parentID, name, true)
	if err != nil {
		return "", err
	}
	if id != "" {
		g.dirCache[cacheKey] = id
		return id, nil
	}
	if !create {
		return "", nil
	}
	id, err = g.createFolder(ctx, parentID, name)
	if err != nil {
		return "", err
	}
	g.dirCache[cacheKey] = id
	return id, nil
}

func (g *GDrive) findChild(ctx context.Context, parentID, name string, folderOnly bool) (string, error) {
	escapedName := strings.ReplaceAll(name, `'`, `\'`)
	q := fmt.Sprintf("'%s' in parents and name = '%s' and trashed = false", parentID, escapedName)
	if folderOnly {
		q += fmt.Sprintf(" and mimeType = '%s'", gdriveFolderMIME)
	} else {
		q += fmt.Sprintf(" and mimeType != '%s'", gdriveFolderMIME)
	}
	u := fmt.Sprintf("%s/files?q=%s&fields=files(id,name)&pageSize=2&supportsAllDrives=true&includeItemsFromAllDrives=true",
		g.apiBase, url.QueryEscape(q))

	resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gdrive list HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		Files []struct {
			ID string `json:"id"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return "", err
	}
	if len(res.Files) == 0 {
		return "", nil
	}
	return res.Files[0].ID, nil
}

func (g *GDrive) createFolder(ctx context.Context, parentID, name string) (string, error) {
	meta := map[string]any{
		"name":     name,
		"mimeType": gdriveFolderMIME,
		"parents":  []string{parentID},
	}
	payload, _ := json.Marshal(meta)
	u := fmt.Sprintf("%s/files?fields=id&supportsAllDrives=true", g.apiBase)
	resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("gdrive create folder %q HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("gdrive create folder %q: empty id", name)
	}
	return out.ID, nil
}

func (g *GDrive) findObjectFileID(ctx context.Context, hash string) (string, error) {
	prefix, name, err := casObjectPath(hash)
	if err != nil {
		return "", err
	}
	// Lookup errors must propagate. Treating them as "not found" would make
	// Exists report absence after a transient Drive/API failure, and cloud GC
	// would then drop live members from the keep set.
	//
	// 1. Canonical layout: <base>/files/md5/<2>/<30>
	md5Root, err := g.resolveMD5Root(ctx, false)
	if err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			// The optional remote subpath is confirmed missing, so the object
			// cannot exist yet. Push uses Exists before Put, and Put creates
			// the subpath.
			return "", nil
		}
		return "", err
	}
	if md5Root != "" {
		shardID, err := g.lookupOrCreateFolder(ctx, md5Root, prefix, false)
		if err != nil {
			return "", err
		}
		if shardID != "" {
			id, err := g.findChild(ctx, shardID, name, false)
			if err != nil {
				return "", err
			}
			if id != "" {
				return id, nil
			}
		}
	}
	// 2. Legacy flat layout fallback: <base>/<2>/<30>
	base, err := g.resolveBaseFolder(ctx, false)
	if err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			return "", nil
		}
		return "", err
	}
	if base == "" {
		return "", nil
	}
	shardID, err := g.lookupOrCreateFolder(ctx, base, prefix, false)
	if err != nil {
		return "", err
	}
	if shardID == "" {
		return "", nil
	}
	return g.findChild(ctx, shardID, name, false)
}

func (g *GDrive) Exists(ctx context.Context, hash string) (bool, error) {
	id, err := g.findObjectFileID(ctx, hash)
	return id != "", err
}

func (g *GDrive) Get(ctx context.Context, hash string) (io.ReadCloser, error) {
	id, err := g.findObjectFileID(ctx, hash)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return nil, fmt.Errorf("gdrive object %s not found", hash)
	}
	u := fmt.Sprintf("%s/files/%s?alt=media&supportsAllDrives=true&acknowledgeAbuse=true", g.apiBase, url.PathEscape(id))
	resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("gdrive download %s HTTP %d: %s", hash, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func (g *GDrive) Put(ctx context.Context, hash string, srcPath string) error {
	prefix, name, err := casObjectPath(hash)
	if err != nil {
		return err
	}
	md5Root, err := g.resolveMD5Root(ctx, true)
	if err != nil {
		return err
	}
	shardID, err := g.lookupOrCreateFolder(ctx, md5Root, prefix, true)
	if err != nil {
		return err
	}
	// Skip upload if immutable content-addressed object already exists.
	if existing, err := g.findChild(ctx, shardID, name, false); err != nil {
		return err
	} else if existing != "" {
		return nil
	}

	st, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	if st.Size() <= gdriveResumableMinBytes {
		return g.putMultipart(ctx, shardID, name, srcPath)
	}
	return g.putResumable(ctx, shardID, name, srcPath, st.Size())
}

func (g *GDrive) putMultipart(ctx context.Context, parentID, name, srcPath string) error {
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	meta, _ := json.Marshal(map[string]any{
		"name":    name,
		"parents": []string{parentID},
	})

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	h1 := make(textproto.MIMEHeader)
	h1.Set("Content-Type", "application/json; charset=UTF-8")
	p1, err := mw.CreatePart(h1)
	if err != nil {
		return err
	}
	_, _ = p1.Write(meta)

	h2 := make(textproto.MIMEHeader)
	h2.Set("Content-Type", "application/octet-stream")
	p2, err := mw.CreatePart(h2)
	if err != nil {
		return err
	}
	_, _ = p2.Write(data)
	_ = mw.Close()

	contentType := "multipart/related; boundary=" + mw.Boundary()
	payload := body.Bytes()
	u := fmt.Sprintf("%s/files?uploadType=multipart&fields=id&supportsAllDrives=true", g.uploadBase)

	resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("gdrive multipart upload %s HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (g *GDrive) putResumable(ctx context.Context, parentID, name, srcPath string, totalSize int64) error {
	meta, _ := json.Marshal(map[string]any{
		"name":    name,
		"parents": []string{parentID},
	})
	initURL := fmt.Sprintf("%s/files?uploadType=resumable&supportsAllDrives=true", g.uploadBase)
	initResp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, initURL, bytes.NewReader(meta))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("X-Upload-Content-Type", "application/octet-stream")
		req.Header.Set("X-Upload-Content-Length", fmt.Sprintf("%d", totalSize))
		return req, nil
	})
	if err != nil {
		return err
	}
	sessionURI := initResp.Header.Get("Location")
	initBody, _ := io.ReadAll(io.LimitReader(initResp.Body, 4096))
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || sessionURI == "" {
		return fmt.Errorf("gdrive resumable init %s HTTP %d: %s", name, initResp.StatusCode, strings.TrimSpace(string(initBody)))
	}

	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()

	buf := make([]byte, gdriveChunkBytes)
	var offset int64
	for offset < totalSize {
		n, readErr := io.ReadFull(f, buf)
		if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if n == 0 {
			break
		}
		chunk := buf[:n]
		end := offset + int64(n) - 1
		contentRange := fmt.Sprintf("bytes %d-%d/%d", offset, end, totalSize)

		resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, sessionURI, bytes.NewReader(chunk))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Content-Range", contentRange)
			return req, nil
		})
		if err != nil {
			return err
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		// 308 Resume Incomplete means chunk accepted; 200/201 means upload finished.
		if resp.StatusCode != 308 && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("gdrive resumable chunk %s (%s) HTTP %d: %s", name, contentRange, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		offset += int64(n)
	}
	return nil
}

// List returns top-level entries under the remote root folder (used by `gvc list-url` / `gvc check`).
func (g *GDrive) List(ctx context.Context) ([]string, error) {
	baseID, err := g.resolveBaseFolder(ctx, false)
	if err != nil {
		return nil, err
	}
	q := fmt.Sprintf("'%s' in parents and trashed = false", baseID)
	var out []string
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/files?q=%s&fields=nextPageToken,files(id,name,mimeType)&pageSize=1000&supportsAllDrives=true&includeItemsFromAllDrives=true",
			g.apiBase, url.QueryEscape(q))
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return req, nil
		})
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("gdrive list root HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var res struct {
			NextPageToken string `json:"nextPageToken"`
			Files         []struct {
				Name     string `json:"name"`
				MimeType string `json:"mimeType"`
			} `json:"files"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return nil, err
		}
		for _, f := range res.Files {
			name := f.Name
			if f.MimeType == gdriveFolderMIME {
				name += "/"
			}
			out = append(out, name)
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
		if len(out) > 1_000_000 { // defense against a broken/stuck page token
			break
		}
	}
	return out, nil
}

type gdriveChild struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	MimeType string `json:"mimeType"`
	Size     string `json:"size"`
}

func (g *GDrive) listChildren(ctx context.Context, parentID string, folderOnly bool) ([]gdriveChild, error) {
	q := fmt.Sprintf("'%s' in parents and trashed = false", parentID)
	if folderOnly {
		q += fmt.Sprintf(" and mimeType = '%s'", gdriveFolderMIME)
	} else {
		q += fmt.Sprintf(" and mimeType != '%s'", gdriveFolderMIME)
	}
	var out []gdriveChild
	pageToken := ""
	for {
		u := fmt.Sprintf("%s/files?q=%s&fields=nextPageToken,files(id,name,mimeType,size)&pageSize=1000&supportsAllDrives=true&includeItemsFromAllDrives=true",
			g.apiBase, url.QueryEscape(q))
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return req, nil
		})
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("gdrive list children HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var res struct {
			NextPageToken string        `json:"nextPageToken"`
			Files         []gdriveChild `json:"files"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Files...)
		if res.NextPageToken == "" || len(out) > 1_000_000 {
			break
		}
		pageToken = res.NextPageToken
	}
	return out, nil
}

// WalkObjects visits every CAS object under the remote folder (canonical
// files/md5/<2>/<30>[.dir] and legacy <2>/<30>[.dir] layouts).
func (g *GDrive) WalkObjects(ctx context.Context, fn func(Object) error) error {
	seen := make(map[string]bool)
	walkParent := func(parentID string) error {
		if parentID == "" {
			return nil
		}
		shards, err := g.listChildren(ctx, parentID, true)
		if err != nil {
			return err
		}
		for _, shard := range shards {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(shard.Name) != 2 || !isHexString(shard.Name) {
				continue
			}
			g.dirMu.Lock()
			g.dirCache[parentID+"/"+shard.Name] = shard.ID
			g.dirMu.Unlock()

			files, err := g.listChildren(ctx, shard.ID, false)
			if err != nil {
				return err
			}
			for _, f := range files {
				if err := ctx.Err(); err != nil {
					return err
				}
				base := strings.TrimSuffix(f.Name, ".dir")
				if len(base) != 30 || !isHexString(base) {
					continue
				}
				hash := shard.Name + f.Name
				if seen[hash] {
					continue
				}
				seen[hash] = true
				size, _ := strconv.ParseInt(f.Size, 10, 64)
				if err := fn(Object{Hash: hash, Size: size}); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if md5Root, err := g.resolveMD5Root(ctx, false); err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			return nil
		}
		return err
	} else if md5Root != "" {
		if err := walkParent(md5Root); err != nil {
			return err
		}
	}
	if baseID, err := g.resolveBaseFolder(ctx, false); err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			return nil
		}
		return err
	} else if baseID != "" {
		if err := walkParent(baseID); err != nil {
			return err
		}
	}
	return nil
}

// Delete permanently removes hash from Google Drive (both canonical and legacy
// layouts if present). Deleting a missing object is a no-op.
func (g *GDrive) Delete(ctx context.Context, hash string) error {
	prefix, name, err := casObjectPath(hash)
	if err != nil {
		return err
	}
	var ids []string
	if md5Root, err := g.resolveMD5Root(ctx, false); err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			return nil
		}
		return err
	} else if md5Root != "" {
		if shardID, err := g.lookupOrCreateFolder(ctx, md5Root, prefix, false); err != nil {
			return err
		} else if shardID != "" {
			if id, err := g.findChild(ctx, shardID, name, false); err != nil {
				return err
			} else if id != "" {
				ids = append(ids, id)
			}
		}
	}
	if baseID, err := g.resolveBaseFolder(ctx, false); err != nil {
		if errors.Is(err, errGDriveSubpathNotFound) {
			return nil
		}
		return err
	} else if baseID != "" {
		if shardID, err := g.lookupOrCreateFolder(ctx, baseID, prefix, false); err != nil {
			return err
		} else if shardID != "" {
			if id, err := g.findChild(ctx, shardID, name, false); err != nil {
				return err
			} else if id != "" {
				ids = append(ids, id)
			}
		}
	}
	for _, id := range ids {
		u := fmt.Sprintf("%s/files/%s?supportsAllDrives=true", g.apiBase, url.PathEscape(id))
		resp, err := g.doAuthorized(ctx, func(token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return req, nil
		})
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
			return fmt.Errorf("gdrive delete %s (%s) HTTP %d: %s", hash, id, resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return nil
}

// isGDriveRateLimit reports whether a Drive 403 error body is a transient
// quota/rate-limit error worth retrying.
func isGDriveRateLimit(body string) bool {
	for _, marker := range []string{
		"rateLimitExceeded",
		"userRateLimitExceeded",
		"sharingRateLimitExceeded",
		"quotaExceeded",
	} {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}
