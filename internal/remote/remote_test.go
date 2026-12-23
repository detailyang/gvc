package remote

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/detailyang/gvc/internal/auth"
)

func TestS3PutExistsGetList(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("list-type") == "2" {
			mu.Lock()
			var b strings.Builder
			b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
			for k := range objects {
				b.WriteString(`<Contents><Key>` + k + `</Key></Contents>`)
			}
			b.WriteString(`</ListBucketResult>`)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(b.String()))
			return
		}

		key := strings.TrimPrefix(r.URL.Path, "/mybucket/")
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			_, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	s3, err := NewS3("s3://mybucket/gvc", &auth.S3Credentials{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "SECRETEXAMPLE",
		EndpointURL:     srv.URL,
		Region:          "auto",
		Source:          "test",
	}, srv.Client())
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	payload := []byte("hello gvc s3 protocol")
	sum := md5.Sum(payload)
	hash := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := s3.Put(ctx, hash, tmp); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ok, err := s3.Exists(ctx, hash)
	if err != nil || !ok {
		t.Fatalf("Exists: ok=%v err=%v", ok, err)
	}
	rc, err := s3.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != string(payload) {
		t.Fatalf("Get mismatch: got %q, want %q", string(got), string(payload))
	}
	keys, err := s3.List(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("List: keys=%v err=%v", keys, err)
	}
	wantKey := "gvc/files/md5/" + hash[:2] + "/" + hash[2:]
	if keys[0] != wantKey {
		t.Fatalf("unexpected S3 key: got %q, want %q", keys[0], wantKey)
	}
}

func TestGDriveTokenAndPutGet(t *testing.T) {
	type node struct {
		id       string
		parent   string
		name     string
		mimeType string
		data     []byte
	}
	var mu sync.Mutex
	nodes := map[string]*node{
		"root-folder": {id: "root-folder", name: "demo-gvc-assets", mimeType: gdriveFolderMIME},
	}
	seq := 0
	nextID := func() string {
		seq++
		return "id-" + hex.EncodeToString([]byte{byte(seq)})
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-123",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// Upload endpoint (Google Drive v3 uses multipart/related)
		if strings.HasPrefix(r.URL.Path, "/upload/files") && r.Method == http.MethodPost {
			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "multipart/related" {
				http.Error(w, "expected multipart/related", http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			p1, _ := mr.NextPart()
			metaBytes, _ := io.ReadAll(p1)
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.Unmarshal(metaBytes, &meta)
			p2, _ := mr.NextPart()
			data, _ := io.ReadAll(p2)

			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mimeType: "application/octet-stream", data: data}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}

		// API endpoint
		if r.URL.Path == "/api/files" && r.Method == http.MethodPost {
			var meta struct {
				Name     string   `json:"name"`
				MimeType string   `json:"mimeType"`
				Parents  []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mimeType: meta.MimeType}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}

		if r.URL.Path == "/api/files" && r.Method == http.MethodGet {
			q := r.URL.Query().Get("q")
			mu.Lock()
			var matches []map[string]string
			for _, n := range nodes {
				if !strings.Contains(q, "'"+n.parent+"' in parents") {
					continue
				}
				if strings.Contains(q, "name = '") && !strings.Contains(q, "name = '"+n.name+"'") {
					continue
				}
				if strings.Contains(q, "mimeType = '"+gdriveFolderMIME+"'") && n.mimeType != gdriveFolderMIME {
					continue
				}
				if strings.Contains(q, "mimeType != '"+gdriveFolderMIME+"'") && n.mimeType == gdriveFolderMIME {
					continue
				}
				matches = append(matches, map[string]string{"id": n.id, "name": n.name, "mimeType": n.mimeType})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"files": matches})
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/files/") && r.Method == http.MethodGet {
			id := strings.TrimPrefix(r.URL.Path, "/api/files/")
			mu.Lock()
			n, ok := nodes[id]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("alt") == "media" {
				_, _ = w.Write(n.data)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": n.id, "name": n.name, "mimeType": n.mimeType})
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		Source:       "test",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.uploadBase = srv.URL + "/upload"
	gd.tokenURL = srv.URL + "/token"

	ctx := context.Background()
	if err := gd.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}

	payload := []byte("hello gdrive cas")
	sum := md5.Sum(payload)
	hash := hex.EncodeToString(sum[:])

	src := filepath.Join(t.TempDir(), "asset.bin")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gd.Put(ctx, hash, src); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ok, err := gd.Exists(ctx, hash)
	if err != nil || !ok {
		t.Fatalf("Exists: ok=%v err=%v", ok, err)
	}
	rc, err := gd.Get(ctx, hash)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != string(payload) {
		t.Fatalf("Get mismatch: got %q, want %q", string(got), string(payload))
	}
}

func TestGDriveServiceAccountJWTExchange(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	var sawGrantType, sawAssertion bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			if r.FormValue("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				sawGrantType = true
			}
			if len(strings.Split(r.FormValue("assertion"), ".")) == 3 {
				sawAssertion = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "sa-tok-456",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer sa-tok-456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id":       "root-folder",
			"name":     "assets",
			"mimeType": gdriveFolderMIME,
		})
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{
		ServiceAccount: &auth.ServiceAccountKey{
			Type:        "service_account",
			ClientEmail: "bot@demo.iam.gserviceaccount.com",
			PrivateKey:  pemStr,
			TokenURI:    srv.URL + "/token",
		},
		Source: "test-sa",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"

	if err := gd.Check(context.Background()); err != nil {
		t.Fatalf("Check with Service Account: %v", err)
	}
	if !sawGrantType || !sawAssertion {
		t.Fatalf("expected jwt-bearer exchange, sawGrantType=%v sawAssertion=%v", sawGrantType, sawAssertion)
	}
}

func TestGDriveListPaginates(t *testing.T) {
	var mu sync.Mutex
	var sawPageToken []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case r.URL.Path == "/api/files":
			token := r.URL.Query().Get("pageToken")
			mu.Lock()
			sawPageToken = append(sawPageToken, token)
			mu.Unlock()
			if token == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"nextPageToken": "page-2",
					"files": []map[string]string{
						{"name": "a.txt", "mimeType": "text/plain"},
						{"name": "files", "mimeType": gdriveFolderMIME},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]string{
					{"name": "b.txt", "mimeType": "text/plain"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{RefreshToken: "rt", ClientID: "cid", ClientSecret: "cs", Source: "test"}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.tokenURL = srv.URL + "/token"
	gd.retryBase = time.Millisecond

	entries, err := gd.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := []string{"a.txt", "files/", "b.txt"}
	if strings.Join(entries, ",") != strings.Join(want, ",") {
		t.Fatalf("List = %v, want %v", entries, want)
	}
	mu.Lock()
	pages := append([]string(nil), sawPageToken...)
	mu.Unlock()
	if len(pages) != 2 || pages[0] != "" || pages[1] != "page-2" {
		t.Fatalf("pageToken requests = %v, want [\"\" page-2]", pages)
	}
}

func TestGDriveRetriesRateLimit403(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"errors":[{"reason":"rateLimitExceeded"}],"message":"Rate Limit Exceeded"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{}})
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{RefreshToken: "rt", ClientID: "cid", ClientSecret: "cs", Source: "test"}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.tokenURL = srv.URL + "/token"
	gd.retryBase = time.Millisecond

	if _, err := gd.List(context.Background()); err != nil {
		t.Fatalf("List after 403 rate limit: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (one retry)", calls)
	}
}

func TestGDriveDoesNotRetryNonRateLimit403(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		mu.Lock()
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"errors":[{"reason":"insufficientFilePermissions"}],"message":"The user does not have sufficient permissions"}}`))
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{RefreshToken: "rt", ClientID: "cid", ClientSecret: "cs", Source: "test"}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.tokenURL = srv.URL + "/token"
	gd.retryBase = time.Millisecond

	_, err = gd.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("List: got %v, want 403 error", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry for permission error)", calls)
	}
}

func TestS3WalkObjectsAndDelete(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("list-type") == "2" {
			mu.Lock()
			var b strings.Builder
			b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
			b.WriteString(`<IsTruncated>false</IsTruncated>`)
			for k, v := range objects {
				b.WriteString(`<Contents><Key>` + k + `</Key><Size>` + strings.TrimSpace(string([]byte{byte('0' + len(v))})) + `</Size></Contents>`)
			}
			b.WriteString(`</ListBucketResult>`)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(b.String()))
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/mybucket/")
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			_, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	s3, err := NewS3("s3://mybucket/gvc", &auth.S3Credentials{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "SECRETEXAMPLE",
		EndpointURL:     srv.URL,
		Region:          "auto",
		Source:          "test",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	p1 := []byte("12345")
	sum1 := md5.Sum(p1)
	h1 := hex.EncodeToString(sum1[:])
	tmp1 := filepath.Join(t.TempDir(), "b1")
	if err := os.WriteFile(tmp1, p1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s3.Put(ctx, h1, tmp1); err != nil {
		t.Fatal(err)
	}
	// Non-CAS object under same prefix must be skipped.
	mu.Lock()
	objects["gvc/notes.txt"] = []byte("abc")
	mu.Unlock()

	var walked []Object
	if err := s3.WalkObjects(ctx, func(obj Object) error {
		walked = append(walked, obj)
		return nil
	}); err != nil {
		t.Fatalf("WalkObjects: %v", err)
	}
	if len(walked) != 1 || walked[0].Hash != h1 || walked[0].Size != 5 {
		t.Fatalf("WalkObjects = %+v, want [{%s 5}]", walked, h1)
	}
	if err := s3.Delete(ctx, h1); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if ok, _ := s3.Exists(ctx, h1); ok {
		t.Fatal("h1 still exists after S3 Delete")
	}
}

func TestGDriveWalkObjectsAndDelete(t *testing.T) {
	type node struct {
		id       string
		parent   string
		name     string
		mimeType string
		data     []byte
	}
	var mu sync.Mutex
	nodes := map[string]*node{
		"root-folder": {id: "root-folder", name: "root", mimeType: gdriveFolderMIME},
	}
	seq := 0
	nextID := func() string {
		seq++
		return "id-" + hex.EncodeToString([]byte{byte(seq)})
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/upload/files") && r.Method == http.MethodPost {
			_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			mr := multipart.NewReader(r.Body, params["boundary"])
			p1, _ := mr.NextPart()
			metaBytes, _ := io.ReadAll(p1)
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.Unmarshal(metaBytes, &meta)
			p2, _ := mr.NextPart()
			data, _ := io.ReadAll(p2)
			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mimeType: "application/octet-stream", data: data}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}
		if r.URL.Path == "/api/files" && r.Method == http.MethodPost {
			var meta struct {
				Name     string   `json:"name"`
				MimeType string   `json:"mimeType"`
				Parents  []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mimeType: meta.MimeType}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}
		if r.URL.Path == "/api/files" && r.Method == http.MethodGet {
			q := r.URL.Query().Get("q")
			mu.Lock()
			var matches []map[string]string
			for _, n := range nodes {
				if !strings.Contains(q, "'"+n.parent+"' in parents") {
					continue
				}
				if strings.Contains(q, "name = '") && !strings.Contains(q, "name = '"+n.name+"'") {
					continue
				}
				if strings.Contains(q, "mimeType = '"+gdriveFolderMIME+"'") && n.mimeType != gdriveFolderMIME {
					continue
				}
				if strings.Contains(q, "mimeType != '"+gdriveFolderMIME+"'") && n.mimeType == gdriveFolderMIME {
					continue
				}
				matches = append(matches, map[string]string{
					"id":       n.id,
					"name":     n.name,
					"mimeType": n.mimeType,
					"size":     strings.TrimSpace(string([]byte{byte('0' + len(n.data))})),
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"files": matches})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/files/") && r.Method == http.MethodDelete {
			id := strings.TrimPrefix(r.URL.Path, "/api/files/")
			mu.Lock()
			delete(nodes, id)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{
		ClientID: "cid", ClientSecret: "csec", RefreshToken: "rt", Source: "test",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.uploadBase = srv.URL + "/upload"
	gd.tokenURL = srv.URL + "/token"

	ctx := context.Background()
	payload := []byte("hello")
	sum := md5.Sum(payload)
	h := hex.EncodeToString(sum[:])
	tmp := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gd.Put(ctx, h, tmp); err != nil {
		t.Fatalf("Put: %v", err)
	}

	var walked []Object
	if err := gd.WalkObjects(ctx, func(obj Object) error {
		walked = append(walked, obj)
		return nil
	}); err != nil {
		t.Fatalf("WalkObjects: %v", err)
	}
	if len(walked) != 1 || walked[0].Hash != h || walked[0].Size != 5 {
		t.Fatalf("WalkObjects = %+v, want [{%s 5}]", walked, h)
	}
	if err := gd.Delete(ctx, h); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if ok, _ := gd.Exists(ctx, h); ok {
		t.Fatal("object still exists after GDrive Delete")
	}
}

func TestGDriveExistsDistinguishesAbsenceFromLookupError(t *testing.T) {
	var mu sync.Mutex
	failList := false
	nodes := map[string]struct {
		parent, name, mime string
	}{
		"root-folder": {name: "root", mime: gdriveFolderMIME},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-exists",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-exists" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/files" && r.Method == http.MethodGet {
			mu.Lock()
			fail := failList
			mu.Unlock()
			if fail {
				http.Error(w, "backend unavailable", http.StatusInternalServerError)
				return
			}
			q := r.URL.Query().Get("q")
			mu.Lock()
			var matches []map[string]string
			for id, n := range nodes {
				if !strings.Contains(q, "'"+n.parent+"' in parents") {
					continue
				}
				if strings.Contains(q, "name = '") && !strings.Contains(q, "name = '"+n.name+"'") {
					continue
				}
				if strings.Contains(q, "mimeType = '"+gdriveFolderMIME+"'") && n.mime != gdriveFolderMIME {
					continue
				}
				if strings.Contains(q, "mimeType != '"+gdriveFolderMIME+"'") && n.mime == gdriveFolderMIME {
					continue
				}
				matches = append(matches, map[string]string{"id": id, "name": n.name})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"files": matches})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder", &auth.GDriveCredentials{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		Source:       "test",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.tokenURL = srv.URL + "/token"
	gd.retryBase = time.Millisecond

	ctx := context.Background()
	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ok, err := gd.Exists(ctx, hash)
	if err != nil || ok {
		t.Fatalf("Exists missing object = ok=%v err=%v, want false, nil", ok, err)
	}

	mu.Lock()
	failList = true
	mu.Unlock()
	ok, err = gd.Exists(ctx, hash)
	if err == nil {
		t.Fatalf("Exists during Drive lookup failure = ok=%v err=nil, want error", ok)
	}
	if ok {
		t.Fatal("Exists reported present after lookup failure")
	}
}

func TestGDriveMissingSubpathExistsThenFirstPut(t *testing.T) {
	type node struct {
		id, parent, name, mime string
		data                   []byte
	}
	var mu sync.Mutex
	failList := false
	nodes := map[string]*node{
		"root-folder": {id: "root-folder", name: "root", mime: gdriveFolderMIME},
	}
	seq := 0
	nextID := func() string {
		seq++
		return fmt.Sprintf("id-%d", seq)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-subpath",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-subpath" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/upload/files") && r.Method == http.MethodPost {
			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "multipart/related" {
				http.Error(w, "expected multipart/related", http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			p1, _ := mr.NextPart()
			metaBytes, _ := io.ReadAll(p1)
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.Unmarshal(metaBytes, &meta)
			p2, _ := mr.NextPart()
			data, _ := io.ReadAll(p2)
			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mime: "application/octet-stream", data: data}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}

		if r.URL.Path == "/api/files" && r.Method == http.MethodPost {
			var meta struct {
				Name     string   `json:"name"`
				MimeType string   `json:"mimeType"`
				Parents  []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			mu.Lock()
			id := nextID()
			nodes[id] = &node{id: id, parent: meta.Parents[0], name: meta.Name, mime: meta.MimeType}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
			return
		}

		if r.URL.Path == "/api/files" && r.Method == http.MethodGet {
			mu.Lock()
			fail := failList
			mu.Unlock()
			if fail {
				http.Error(w, "backend unavailable", http.StatusInternalServerError)
				return
			}
			q := r.URL.Query().Get("q")
			mu.Lock()
			var matches []map[string]string
			for _, n := range nodes {
				if !strings.Contains(q, "'"+n.parent+"' in parents") {
					continue
				}
				if strings.Contains(q, "name = '") && !strings.Contains(q, "name = '"+n.name+"'") {
					continue
				}
				if strings.Contains(q, "mimeType = '"+gdriveFolderMIME+"'") && n.mime != gdriveFolderMIME {
					continue
				}
				if strings.Contains(q, "mimeType != '"+gdriveFolderMIME+"'") && n.mime == gdriveFolderMIME {
					continue
				}
				matches = append(matches, map[string]string{"id": n.id, "name": n.name})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"files": matches})
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	gd, err := NewGDrive("gdrive://root-folder/new/subpath", &auth.GDriveCredentials{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		Source:       "test",
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	gd.apiBase = srv.URL + "/api"
	gd.uploadBase = srv.URL + "/upload"
	gd.tokenURL = srv.URL + "/token"
	gd.retryBase = time.Millisecond

	ctx := context.Background()
	payload := []byte("first-push-bytes")
	sum := md5.Sum(payload)
	hash := hex.EncodeToString(sum[:])

	ok, err := gd.Exists(ctx, hash)
	if err != nil || ok {
		t.Fatalf("Exists on missing subpath = ok=%v err=%v, want false, nil", ok, err)
	}
	walked := 0
	if err := gd.WalkObjects(ctx, func(Object) error {
		walked++
		return nil
	}); err != nil || walked != 0 {
		t.Fatalf("WalkObjects on missing subpath = walked=%d err=%v, want 0, nil", walked, err)
	}
	if err := gd.Delete(ctx, hash); err != nil {
		t.Fatalf("Delete on missing subpath = %v, want nil", err)
	}

	src := filepath.Join(t.TempDir(), "asset.bin")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gd.Put(ctx, hash, src); err != nil {
		t.Fatalf("first Put after missing subpath: %v", err)
	}
	ok, err = gd.Exists(ctx, hash)
	if err != nil || !ok {
		t.Fatalf("Exists after first Put = ok=%v err=%v, want true, nil", ok, err)
	}

	mu.Lock()
	created := map[string]bool{}
	for _, n := range nodes {
		if n.mime == gdriveFolderMIME {
			created[n.name] = true
		}
	}
	mu.Unlock()
	for _, name := range []string{"new", "subpath", "files", "md5"} {
		if !created[name] {
			t.Fatalf("first Put did not create folder %q", name)
		}
	}

	mu.Lock()
	failList = true
	mu.Unlock()
	ok, err = gd.Exists(ctx, hash)
	if err == nil {
		t.Fatalf("Exists during Drive lookup failure on subpath remote = ok=%v err=nil, want error", ok)
	}
	if ok {
		t.Fatal("Exists reported present after lookup failure")
	}
	if err := gd.WalkObjects(ctx, func(Object) error { return nil }); err == nil {
		t.Fatal("WalkObjects during Drive lookup failure = nil, want error")
	}
	if err := gd.Delete(ctx, hash); err == nil {
		t.Fatal("Delete during Drive lookup failure = nil, want error")
	}
}
