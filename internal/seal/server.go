package seal

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// UnlockServerOptions configures the temporary browser-based unlock server
// used by `gvc auth unlock --server` in environments without interactive stdin.
type UnlockServerOptions struct {
	ListenAddr  string
	Timeout     time.Duration
	MaxAttempts int
	RepoLabel   string
	Out         io.Writer
}

const defaultMaxUnlockAttempts = 10

// PromptSecretViaServer starts a temporary HTTP server that serves a minimal
// password/key form, validates submitted secrets against env, and returns the
// verified secret before shutting down.
func PromptSecretViaServer(ctx context.Context, env *Envelope, opts UnlockServerOptions) (string, error) {
	if env == nil {
		return "", errors.New("nil credentials envelope")
	}
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	repoLabel := strings.TrimSpace(opts.RepoLabel)
	if repoLabel == "" {
		repoLabel = DefaultRelPath
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxUnlockAttempts
	}

	csrfBytes := make([]byte, 16)
	if _, err := rand.Read(csrfBytes); err != nil {
		return "", fmt.Errorf("generate csrf token: %w", err)
	}
	csrfToken := hex.EncodeToString(csrfBytes)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	defer ln.Close()

	actualAddr := ln.Addr().String()
	displayURL := formatUnlockURL(actualAddr)

	var (
		doneOnce sync.Once
		unlockMu sync.Mutex
		unlocked bool
		attempts int
		secretCh = make(chan string, 1)
		errCh    = make(chan error, 1)
	)

	setSecurityHeaders := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		setSecurityHeaders(w)
		switch r.Method {
		case http.MethodGet:
			unlockMu.Lock()
			already := unlocked
			unlockMu.Unlock()
			if already {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, renderUnlockSuccessPage(repoLabel))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, ""))

		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, "Invalid form submission."))
				return
			}
			gotCSRF := r.FormValue("csrf")
			if subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(csrfToken)) != 1 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, "Invalid session token. Reload the page and try again."))
				return
			}
			secret := strings.TrimSpace(r.FormValue("secret"))
			if secret == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, "Password or key is required."))
				return
			}

			// Serialize PBKDF2/HKDF verification to avoid CPU amplification.
			unlockMu.Lock()
			if unlocked {
				unlockMu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, renderUnlockSuccessPage(repoLabel))
				return
			}
			_, _, unsealErr := UnsealWithKey(env, secret)
			if unsealErr != nil {
				attempts++
				remaining := maxAttempts - attempts
				unlockMu.Unlock()
				if remaining <= 0 {
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, "Too many failed attempts. Restart `gvc auth unlock --server` to try again."))
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
					doneOnce.Do(func() {
						errCh <- fmt.Errorf("unlock server aborted after %d failed attempts", maxAttempts)
					})
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, renderUnlockFormPage(repoLabel, csrfToken, "Invalid password or key. Please try again."))
				return
			}
			unlocked = true
			unlockMu.Unlock()

			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, renderUnlockSuccessPage(repoLabel))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			doneOnce.Do(func() {
				secretCh <- secret
			})

		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	fmt.Fprintf(out, "gvc unlock server listening on %s (bound to %s)\n", displayURL, actualAddr)
	fmt.Fprintf(out, "Open %s in your browser to unlock %s\n", displayURL, DefaultRelPath)

	var timeoutCh <-chan time.Time
	if opts.Timeout > 0 {
		timer := time.NewTimer(opts.Timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	shutdown := func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}

	select {
	case secret := <-secretCh:
		shutdown()
		return secret, nil
	case err := <-errCh:
		shutdown()
		return "", err
	case <-timeoutCh:
		shutdown()
		return "", fmt.Errorf("unlock server timed out after %s", opts.Timeout)
	case <-ctx.Done():
		shutdown()
		return "", ctx.Err()
	}
}

func formatUnlockURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr + "/"
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	if strings.Contains(host, ":") {
		return fmt.Sprintf("http://[%s]:%s/", host, port)
	}
	return fmt.Sprintf("http://%s:%s/", host, port)
}

func renderUnlockFormPage(repoLabel, csrfToken, errMsg string) string {
	escRepo := html.EscapeString(repoLabel)
	escCSRF := html.EscapeString(csrfToken)
	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err" role="alert">` + html.EscapeString(errMsg) + `</div>`
	}
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unlock gvc — ` + escRepo + `</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f8fa; color: #1f2328; }
  @media (prefers-color-scheme: dark) { body { background: #0d1117; color: #e6edf3; } .card { background: #161b22; border-color: #30363d; } input { background: #0d1117; color: #e6edf3; border-color: #30363d; } }
  .card { width: min(420px, 92vw); background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 24px; box-sizing: border-box; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }
  h1 { font-size: 18px; margin: 0 0 6px; }
  p { font-size: 13px; margin: 0 0 18px; opacity: 0.78; word-break: break-word; }
  label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; font-size: 14px; border: 1px solid #d0d7de; border-radius: 6px; margin-bottom: 14px; }
  button { width: 100%; padding: 10px 14px; font-size: 14px; font-weight: 600; color: #fff; background: #1f883d; border: 0; border-radius: 6px; cursor: pointer; }
  button:hover { background: #1a7f37; }
  .err { background: rgba(207,34,46,0.12); color: #cf222e; border: 1px solid rgba(207,34,46,0.35); border-radius: 6px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px; }
</style>
</head>
<body>
  <main class="card">
    <h1>Unlock gvc credentials</h1>
    <p>Enter the repository password or <code>gvc-key-...</code> for <strong>` + escRepo + `</strong>.</p>
    ` + errBlock + `
    <form method="POST">
      <input type="hidden" name="csrf" value="` + escCSRF + `">
      <label for="secret">Password or Master Key</label>
      <input id="secret" name="secret" type="password" autocomplete="off" autofocus required placeholder="Password or gvc-key-...">
      <button type="submit">Unlock</button>
    </form>
  </main>
</body>
</html>`
}

func renderUnlockSuccessPage(repoLabel string) string {
	escRepo := html.EscapeString(repoLabel)
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unlocked — ` + escRepo + `</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f8fa; color: #1f2328; }
  @media (prefers-color-scheme: dark) { body { background: #0d1117; color: #e6edf3; } .card { background: #161b22; border-color: #30363d; } }
  .card { width: min(420px, 92vw); background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 24px; box-sizing: border-box; text-align: center; }
  h1 { font-size: 18px; margin: 0 0 8px; color: #1f883d; }
  p { font-size: 14px; margin: 0; opacity: 0.82; }
</style>
</head>
<body>
  <main class="card">
    <h1>Unlocked</h1>
    <p><strong>` + escRepo + `</strong> is unlocked. You can close this tab and return to your terminal.</p>
  </main>
</body>
</html>`
}
