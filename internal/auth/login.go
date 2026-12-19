package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const DefaultGoogleAuthURI = "https://accounts.google.com/o/oauth2/v2/auth"

// OAuthClientConfig holds a Google OAuth desktop client's ID and secret.
type OAuthClientConfig struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	AuthURI      string `json:"auth_uri,omitempty"`
	TokenURI     string `json:"token_uri,omitempty"`
}

// ParseGoogleClientConfig parses either a flat JSON object or a Google Cloud Console
// downloaded client_secret_*.json (with top-level "installed" or "web" key).
func ParseGoogleClientConfig(raw []byte) (*OAuthClientConfig, error) {
	var wrapper struct {
		Installed    *OAuthClientConfig `json:"installed"`
		Web          *OAuthClientConfig `json:"web"`
		ClientID     string             `json:"client_id"`
		ClientSecret string             `json:"client_secret"`
		AuthURI      string             `json:"auth_uri"`
		TokenURI     string             `json:"token_uri"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("parse google client config: %w", err)
	}
	var cfg *OAuthClientConfig
	switch {
	case wrapper.Installed != nil:
		cfg = wrapper.Installed
	case wrapper.Web != nil:
		cfg = wrapper.Web
	default:
		cfg = &OAuthClientConfig{
			ClientID:     wrapper.ClientID,
			ClientSecret: wrapper.ClientSecret,
			AuthURI:      wrapper.AuthURI,
			TokenURI:     wrapper.TokenURI,
		}
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("google client config missing client_id or client_secret")
	}
	if cfg.AuthURI == "" {
		cfg.AuthURI = DefaultGoogleAuthURI
	}
	if cfg.TokenURI == "" {
		cfg.TokenURI = DefaultGoogleTokenURI
	}
	return cfg, nil
}

// GDriveCredsPath returns ~/.config/gvc/gdrive/<profile>.json.
func GDriveCredsPath(profile string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine home directory")
	}
	if strings.TrimSpace(profile) == "" {
		profile = "default"
	}
	return filepath.Join(home, ".config", "gvc", "gdrive", profile+".json"), nil
}

// S3CredsPath returns ~/.config/gvc/s3/<profile>.json.
func S3CredsPath(profile string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine home directory")
	}
	if strings.TrimSpace(profile) == "" {
		profile = "default"
	}
	return filepath.Join(home, ".config", "gvc", "s3", profile+".json"), nil
}

// SaveGDriveCredentials writes Google Drive credentials (OAuth or Service Account)
// to ~/.config/gvc/gdrive/<profile>.json with 0600 permissions.
func SaveGDriveCredentials(profile string, rawJSON []byte) (string, error) {
	p, err := GDriveCredsPath(profile)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, rawJSON, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// SaveS3Credentials writes S3 credentials to ~/.config/gvc/s3/<profile>.json with 0600 permissions.
func SaveS3Credentials(profile string, creds *S3Credentials) (string, error) {
	p, err := S3CredsPath(profile)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// LoginGDriveLoopback runs a standard RFC 8252 + PKCE S256 loopback OAuth2 flow
// on 127.0.0.1 and returns the resulting refreshable Google Drive credentials.
func LoginGDriveLoopback(ctx context.Context, client *OAuthClientConfig, httpClient *http.Client, onAuthURL func(authURL string)) (*GDriveCredentials, error) {
	if client == nil || client.ClientID == "" || client.ClientSecret == "" {
		return nil, errors.New("client_id and client_secret are required for Google OAuth login")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback callback: %w", err)
	}
	defer ln.Close()

	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())
	state := randomURLToken(24)
	verifier := randomURLToken(32)
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	authURI := client.AuthURI
	if authURI == "" {
		authURI = DefaultGoogleAuthURI
	}
	q := url.Values{
		"client_id":             {client.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {DefaultGDriveScope},
		"access_type":           {"offline"},
		"prompt":                {"consent"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	fullAuthURL := authURI + "?" + q.Encode()

	type cbResult struct {
		code string
		err  error
	}
	ch := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if errMsg := r.URL.Query().Get("error"); errMsg != "" {
			http.Error(w, "Authorization failed: "+errMsg, http.StatusBadRequest)
			select {
			case ch <- cbResult{err: fmt.Errorf("google oauth error: %s", errMsg)}:
			default:
			}
			return
		}
		if r.URL.Query().Get("state") != state {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			select {
			case ch <- cbResult{err: errors.New("oauth state mismatch")}:
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h3>gvc: Google Drive authorization complete.</h3><p>You may close this window and return to your terminal.</p></body></html>")
		select {
		case ch <- cbResult{code: code}:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if onAuthURL != nil {
		onAuthURL(fullAuthURL)
	}

	var code string
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	}

	tokenURI := client.TokenURI
	if tokenURI == "" {
		tokenURI = DefaultGoogleTokenURI
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {client.ClientID},
		"client_secret": {client.ClientSecret},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange oauth code: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exchange oauth code HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
		AccessToken  string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("parse oauth token response: %w", err)
	}
	if out.RefreshToken == "" {
		return nil, errors.New("google did not return a refresh_token (revoke prior app access or ensure prompt=consent)")
	}
	return &GDriveCredentials{
		ClientID:     client.ClientID,
		ClientSecret: client.ClientSecret,
		RefreshToken: out.RefreshToken,
		Source:       "oauth-login",
	}, nil
}

// OpenBrowser attempts to open URL in the user's default browser (best-effort).
func OpenBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

func randomURLToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
