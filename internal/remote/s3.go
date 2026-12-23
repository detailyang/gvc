package remote

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/detailyang/gvc/internal/auth"
)

const (
	s3MultipartMinBytes = 16 * 1024 * 1024 // 16 MiB
	s3PartBytes         = 16 * 1024 * 1024 // 16 MiB
)

// S3 implements the S3-compatible storage backend (AWS S3, Cloudflare R2, MinIO)
// using pure Go AWS Signature Version 4 (zero SDK dependency bloat).
//
//	s3://<bucket>[/optional/prefix]
//
// Objects are stored at:
//
//	<prefix>/files/md5/<2-hex>/<30-hex>[.dir]
type S3 struct {
	rawURL   string
	bucket   string
	prefix   string
	endpoint *url.URL
	region   string
	creds    *auth.S3Credentials
	http     *http.Client
	pathSty  bool
}

// NewS3 constructs an S3 / Cloudflare R2 backend.
func NewS3(rawURL string, creds *auth.S3Credentials, httpClient *http.Client) (*S3, error) {
	rest := strings.TrimPrefix(strings.TrimSpace(rawURL), "s3://")
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return nil, fmt.Errorf("invalid s3 URL %q: missing bucket", rawURL)
	}
	parts := strings.SplitN(rest, "/", 2)
	bucket := parts[0]
	prefix := ""
	if len(parts) == 2 {
		prefix = strings.Trim(parts[1], "/")
	}

	region := creds.Region
	if region == "" {
		region = "us-east-1"
	}

	var ep *url.URL
	var err error
	pathStyle := false
	if creds.EndpointURL != "" {
		ep, err = url.Parse(strings.TrimRight(creds.EndpointURL, "/"))
		if err != nil {
			return nil, fmt.Errorf("invalid s3 endpointurl %q: %w", creds.EndpointURL, err)
		}
		pathStyle = true
	} else {
		ep, _ = url.Parse(fmt.Sprintf("https://%s.s3.%s.amazonaws.com", bucket, region))
	}

	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &S3{
		rawURL:   rawURL,
		bucket:   bucket,
		prefix:   prefix,
		endpoint: ep,
		region:   region,
		creds:    creds,
		http:     httpClient,
		pathSty:  pathStyle,
	}, nil
}

func (s *S3) Scheme() string     { return "s3" }
func (s *S3) URL() string        { return s.rawURL }
func (s *S3) AuthSource() string { return s.creds.Source }

func (s *S3) objectKey(hash string, legacy bool) (string, error) {
	p, name, err := casObjectPath(hash)
	if err != nil {
		return "", err
	}
	rel := path.Join("files", "md5", p, name)
	if legacy {
		rel = path.Join(p, name)
	}
	if s.prefix != "" {
		return s.prefix + "/" + rel, nil
	}
	return rel, nil
}

func (s *S3) objectURL(key string, query url.Values) string {
	u := *s.endpoint
	if s.pathSty {
		if key != "" {
			u.Path = "/" + s.bucket + "/" + strings.TrimPrefix(key, "/")
		} else {
			u.Path = "/" + s.bucket
		}
	} else {
		if key != "" {
			u.Path = "/" + strings.TrimPrefix(key, "/")
		} else {
			u.Path = "/"
		}
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (s *S3) signAndDo(ctx context.Context, method, key string, query url.Values, body []byte, contentType string) (*http.Response, error) {
	var bodyReader io.Reader
	payloadHash := sha256Hex(body)
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	target := s.objectURL(key, query)
	req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	s.signV4(req, payloadHash, time.Now().UTC())
	return s.http.Do(req)
}

func (s *S3) signV4(req *http.Request, payloadHash string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if s.creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.creds.SessionToken)
	}

	// Canonical headers (lowercase, sorted).
	headerKeys := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if s.creds.SessionToken != "" {
		headerKeys = append(headerKeys, "x-amz-security-token")
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		val := req.Header.Get(k)
		if k == "host" {
			val = req.URL.Host
		}
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(val))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonURI := awsEscapePath(req.URL.Path)
	canonQuery := canonicalQueryString(req.URL.Query())
	canonicalReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.creds.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.creds.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func (s *S3) Check(ctx context.Context) error {
	_, err := s.List(ctx)
	return err
}

func (s *S3) Exists(ctx context.Context, hash string) (bool, error) {
	for _, legacy := range []bool{false, true} {
		key, err := s.objectKey(hash, legacy)
		if err != nil {
			return false, err
		}
		resp, err := s.signAndDo(ctx, http.MethodHead, key, nil, nil, "")
		if err != nil {
			return false, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true, nil
		}
		if resp.StatusCode != http.StatusNotFound {
			return false, fmt.Errorf("s3 HEAD %s HTTP %d", key, resp.StatusCode)
		}
	}
	return false, nil
}

func (s *S3) Get(ctx context.Context, hash string) (io.ReadCloser, error) {
	for _, legacy := range []bool{false, true} {
		key, err := s.objectKey(hash, legacy)
		if err != nil {
			return nil, err
		}
		resp, err := s.signAndDo(ctx, http.MethodGet, key, nil, nil, "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			return resp.Body, nil
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("s3 GET %s HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil, fmt.Errorf("s3 object %s not found", hash)
}

func (s *S3) Put(ctx context.Context, hash string, srcPath string) error {
	key, err := s.objectKey(hash, false)
	if err != nil {
		return err
	}
	if ok, err := s.Exists(ctx, hash); err == nil && ok {
		return nil
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	if st.Size() <= s3MultipartMinBytes {
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		resp, err := s.signAndDo(ctx, http.MethodPut, key, nil, data, "application/octet-stream")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("s3 PUT %s HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		return nil
	}
	return s.putMultipart(ctx, key, srcPath)
}

func (s *S3) putMultipart(ctx context.Context, key, srcPath string) error {
	initQ := url.Values{"uploads": {""}}
	resp, err := s.signAndDo(ctx, http.MethodPost, key, initQ, nil, "application/octet-stream")
	if err != nil {
		return err
	}
	initBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("s3 create multipart %s HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(initBody)))
	}
	var initRes struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(initBody, &initRes); err != nil || initRes.UploadID == "" {
		return fmt.Errorf("s3 create multipart %s: missing UploadId", key)
	}

	abort := func() {
		q := url.Values{"uploadId": {initRes.UploadID}}
		if r, e := s.signAndDo(context.Background(), http.MethodDelete, key, q, nil, ""); e == nil {
			_ = r.Body.Close()
		}
	}

	f, err := os.Open(srcPath)
	if err != nil {
		abort()
		return err
	}
	defer f.Close()

	type completedPart struct {
		XMLName    xml.Name `xml:"Part"`
		PartNumber int      `xml:"PartNumber"`
		ETag       string   `xml:"ETag"`
	}
	var parts []completedPart
	buf := make([]byte, s3PartBytes)
	partNum := 1
	for {
		n, readErr := io.ReadFull(f, buf)
		if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
			abort()
			return readErr
		}
		if n == 0 {
			break
		}
		q := url.Values{
			"partNumber": {fmt.Sprintf("%d", partNum)},
			"uploadId":   {initRes.UploadID},
		}
		pr, err := s.signAndDo(ctx, http.MethodPut, key, q, buf[:n], "application/octet-stream")
		if err != nil {
			abort()
			return err
		}
		etag := pr.Header.Get("ETag")
		msg, _ := io.ReadAll(io.LimitReader(pr.Body, 4096))
		_ = pr.Body.Close()
		if pr.StatusCode != http.StatusOK {
			abort()
			return fmt.Errorf("s3 upload part %d HTTP %d: %s", partNum, pr.StatusCode, strings.TrimSpace(string(msg)))
		}
		parts = append(parts, completedPart{PartNumber: partNum, ETag: etag})
		partNum++
	}

	type completeReq struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}
	xmlBody, err := xml.Marshal(completeReq{Parts: parts})
	if err != nil {
		abort()
		return err
	}
	compQ := url.Values{"uploadId": {initRes.UploadID}}
	cr, err := s.signAndDo(ctx, http.MethodPost, key, compQ, xmlBody, "application/xml")
	if err != nil {
		abort()
		return err
	}
	defer cr.Body.Close()
	if cr.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(cr.Body, 4096))
		return fmt.Errorf("s3 complete multipart %s HTTP %d: %s", key, cr.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (s *S3) List(ctx context.Context) ([]string, error) {
	q := url.Values{
		"list-type": {"2"},
		"max-keys":  {"100"},
	}
	if s.prefix != "" {
		q.Set("prefix", s.prefix+"/")
	}
	resp, err := s.signAndDo(ctx, http.MethodGet, "", q, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("s3 ListObjectsV2 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		Contents []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Contents))
	for _, c := range res.Contents {
		out = append(out, c.Key)
	}
	return out, nil
}

// WalkObjects paginates ListObjectsV2 across the configured prefix and invokes
// fn for every valid CAS object (canonical files/md5 or legacy flat layout).
func (s *S3) WalkObjects(ctx context.Context, fn func(Object) error) error {
	seen := make(map[string]bool)
	continuationToken := ""
	stripPrefix := ""
	if s.prefix != "" {
		stripPrefix = s.prefix + "/"
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		q := url.Values{
			"list-type": {"2"},
			"max-keys":  {"1000"},
		}
		if stripPrefix != "" {
			q.Set("prefix", stripPrefix)
		}
		if continuationToken != "" {
			q.Set("continuation-token", continuationToken)
		}
		resp, err := s.signAndDo(ctx, http.MethodGet, "", q, nil, "")
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("s3 ListObjectsV2 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var res struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key  string `xml:"Key"`
				Size int64  `xml:"Size"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(body, &res); err != nil {
			return err
		}
		for _, c := range res.Contents {
			rel := c.Key
			if stripPrefix != "" {
				if !strings.HasPrefix(rel, stripPrefix) {
					continue
				}
				rel = strings.TrimPrefix(rel, stripPrefix)
			}
			hash, ok := parseCASRelativeKey(rel)
			if !ok || seen[hash] {
				continue
			}
			seen[hash] = true
			if err := fn(Object{Hash: hash, Size: c.Size}); err != nil {
				return err
			}
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		continuationToken = res.NextContinuationToken
	}
	return nil
}

// Delete removes hash from both canonical and legacy S3 key paths if present.
func (s *S3) Delete(ctx context.Context, hash string) error {
	for _, legacy := range []bool{false, true} {
		key, err := s.objectKey(hash, legacy)
		if err != nil {
			return err
		}
		resp, err := s.signAndDo(ctx, http.MethodDelete, key, nil, nil, "")
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
			return fmt.Errorf("s3 DELETE %s HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsEscapePath(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		segs[i] = awsURIEncode(seg)
	}
	return strings.Join(segs, "/")
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
