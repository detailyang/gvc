package seal

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPromptSecretViaServer(t *testing.T) {
	payload := &Payload{
		Remotes: map[string]RemoteEntry{
			"origin": {Scheme: "s3", AccessKeyID: "AKIA", SecretAccessKey: "SEC"},
		},
	}
	env, err := Seal("test-repo", payload, []RecipientSpec{
		{MasterKeyOrPassphrase: "correct-horse-battery", Label: "test"},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	var out bytes.Buffer
	urlReady := make(chan string, 1)
	writer := &sniffWriter{
		buf: &out,
		onWrite: func(s string) {
			if m := regexp.MustCompile(`http://127\.0\.0\.1:\d+/`).FindString(s); m != "" {
				select {
				case urlReady <- m:
				default:
				}
			}
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	type result struct {
		secret string
		err    error
	}
	resCh := make(chan result, 1)
	go func() {
		sec, err := PromptSecretViaServer(ctx, env, UnlockServerOptions{
			ListenAddr: "127.0.0.1:0",
			Timeout:    10 * time.Second,
			RepoLabel:  "demo-repo",
			Out:        writer,
		})
		resCh <- result{secret: sec, err: err}
	}()

	var baseURL string
	select {
	case baseURL = <-urlReady:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server URL; output=%q", out.String())
	}

	// 1. GET / returns the HTML form with a CSRF token and strict headers.
	resp, err := http.Get(baseURL)
	if err != nil {
		t.Fatalf("GET %s: %v", baseURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}
	csrfMatch := regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`).FindSubmatch(body)
	if len(csrfMatch) != 2 {
		t.Fatalf("missing csrf token in HTML: %s", body)
	}
	csrf := string(csrfMatch[1])

	// 2. POST with wrong CSRF is rejected (403).
	badCSRFResp, err := http.PostForm(baseURL, url.Values{"csrf": {"wrong"}, "secret": {"correct-horse-battery"}})
	if err != nil {
		t.Fatalf("POST bad csrf: %v", err)
	}
	_ = badCSRFResp.Body.Close()
	if badCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf status = %d, want 403", badCSRFResp.StatusCode)
	}

	// 3. POST with wrong password returns 401 and allows retry.
	wrongResp, err := http.PostForm(baseURL, url.Values{"csrf": {csrf}, "secret": {"wrong-password"}})
	if err != nil {
		t.Fatalf("POST wrong password: %v", err)
	}
	wrongBody, _ := io.ReadAll(wrongResp.Body)
	_ = wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(wrongBody), "Invalid password") {
		t.Fatalf("wrong password response: status=%d body=%s", wrongResp.StatusCode, wrongBody)
	}

	// 4. POST with correct password returns 200 and unblocks PromptSecretViaServer.
	okResp, err := http.PostForm(baseURL, url.Values{"csrf": {csrf}, "secret": {"correct-horse-battery"}})
	if err != nil {
		t.Fatalf("POST valid password: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || !strings.Contains(string(okBody), "Unlocked") {
		t.Fatalf("valid password response: status=%d body=%s", okResp.StatusCode, okBody)
	}

	got := <-resCh
	if got.err != nil {
		t.Fatalf("PromptSecretViaServer error: %v", got.err)
	}
	if got.secret != "correct-horse-battery" {
		t.Fatalf("secret = %q, want correct-horse-battery", got.secret)
	}
}

func TestPromptSecretViaServerTimeout(t *testing.T) {
	payload := &Payload{Remotes: map[string]RemoteEntry{}}
	env, err := Seal("timeout-repo", payload, []RecipientSpec{
		{MasterKeyOrPassphrase: "pw", Label: "test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_, err = PromptSecretViaServer(context.Background(), env, UnlockServerOptions{
		ListenAddr: "127.0.0.1:0",
		Timeout:    50 * time.Millisecond,
		Out:        &out,
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("timeout err = %v, want timed out error", err)
	}
}

type sniffWriter struct {
	buf     *bytes.Buffer
	onWrite func(string)
}

func (w *sniffWriter) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if w.onWrite != nil {
		w.onWrite(w.buf.String())
	}
	return n, err
}
