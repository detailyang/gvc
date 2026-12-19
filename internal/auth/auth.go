package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/detailyang/gvc/internal/dvc"
	"github.com/detailyang/gvc/internal/seal"
)

// GDriveCredentials holds credentials for Google Drive API v3.
// Exactly one of the following modes is populated:
//   - Direct bearer token: AccessToken (optional ExpiresAt)
//   - Google Service Account: ServiceAccount (RS256 JWT assertion)
//   - OAuth2 user refresh token: ClientID + ClientSecret + RefreshToken
type GDriveCredentials struct {
	AccessToken    string             `json:"access_token,omitempty"`
	ExpiresAt      time.Time          `json:"expires_at,omitempty"`
	ClientID       string             `json:"client_id,omitempty"`
	ClientSecret   string             `json:"client_secret,omitempty"`
	RefreshToken   string             `json:"refresh_token,omitempty"`
	ServiceAccount *ServiceAccountKey `json:"-"`
	Source         string             `json:"-"`
}

// S3Credentials holds credentials for S3-compatible storage (AWS S3, Cloudflare R2, MinIO).
type S3Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	EndpointURL     string `json:"endpoint_url,omitempty"`
	Region          string `json:"region,omitempty"`
	Source          string `json:"-"`
}

// ResolveGDrive resolves Google Drive credentials using standard, vendor-neutral sources:
//  1. GVC_GDRIVE_ACCESS_TOKEN (direct short-lived bearer token)
//  2. GDRIVE_CREDENTIALS_DATA (DVC-compatible JSON: service_account, OAuth refresh, or access_token)
//  3. Service Account JSON (GVC_GDRIVE_SERVICE_ACCOUNT_JSON, remote.gdrive_service_account_json_file_path, or GOOGLE_APPLICATION_CREDENTIALS)
//  4. GVC_GDRIVE_REFRESH_TOKEN / DVC_GDRIVE_REFRESH_TOKEN (+ CLIENT_ID/SECRET)
//  5. External credential_helper (remote.credential_helper or GVC_CREDENTIAL_HELPER)
//  6. Google Application Default Credentials (~/.config/gcloud/application_default_credentials.json)
//  7. Local cached credentials (gdrive_user_credentials_file, ~/.config/gvc/gdrive/<profile>.json, or legacy pydrive2fs cache)
func ResolveGDrive(ctx context.Context, remote *dvc.RemoteConfig) (*GDriveCredentials, error) {
	if remote == nil {
		remote = &dvc.RemoteConfig{}
	}

	// 1. Direct bearer token
	if tok := strings.TrimSpace(os.Getenv("GVC_GDRIVE_ACCESS_TOKEN")); tok != "" {
		return &GDriveCredentials{
			AccessToken: tok,
			Source:      "env:GVC_GDRIVE_ACCESS_TOKEN",
		}, nil
	}

	// 2. GDRIVE_CREDENTIALS_DATA (100% DVC compatible; supports OAuth JSON, service_account JSON, or access_token JSON)
	if raw := strings.TrimSpace(os.Getenv("GDRIVE_CREDENTIALS_DATA")); raw != "" {
		return parseGDriveJSON([]byte(raw), remote, "env:GDRIVE_CREDENTIALS_DATA")
	}

	// 3. Explicit Service Account JSON (env inline/path, remote config, or GOOGLE_APPLICATION_CREDENTIALS)
	if raw := strings.TrimSpace(os.Getenv("GVC_GDRIVE_SERVICE_ACCOUNT_JSON")); raw != "" {
		return parseGDriveInputOrFile(raw, remote, "env:GVC_GDRIVE_SERVICE_ACCOUNT_JSON")
	}
	if p := strings.TrimSpace(remote.GDriveServiceAccount); p != "" {
		return parseGDriveFile(p, remote, "config:gdrive_service_account_json_file_path")
	}
	if p := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")); p != "" {
		return parseGDriveFile(p, remote, "env:GOOGLE_APPLICATION_CREDENTIALS")
	}

	// 4. GVC_GDRIVE_REFRESH_TOKEN / DVC_GDRIVE_REFRESH_TOKEN
	for _, envName := range []string{"GVC_GDRIVE_REFRESH_TOKEN", "DVC_GDRIVE_REFRESH_TOKEN"} {
		raw := strings.TrimSpace(os.Getenv(envName))
		if raw == "" {
			continue
		}
		cid := firstNonEmpty(os.Getenv("GVC_GDRIVE_CLIENT_ID"), os.Getenv("DVC_GDRIVE_CLIENT_ID"), remote.GDriveClientID)
		sec := firstNonEmpty(os.Getenv("GVC_GDRIVE_CLIENT_SECRET"), os.Getenv("DVC_GDRIVE_CLIENT_SECRET"), remote.GDriveClientSecret)
		if strings.HasPrefix(raw, "{") {
			creds, err := parseGDriveJSON([]byte(raw), remote, "env:"+envName)
			if err != nil {
				return nil, err
			}
			if cid != "" && creds.ClientID == "" {
				creds.ClientID = cid
			}
			if sec != "" && creds.ClientSecret == "" {
				creds.ClientSecret = sec
			}
			return creds, nil
		}
		if cid == "" || sec == "" {
			return nil, fmt.Errorf("%s is set as a bare token, but client_id/client_secret are missing", envName)
		}
		return &GDriveCredentials{
			ClientID:     cid,
			ClientSecret: sec,
			RefreshToken: raw,
			Source:       "env:" + envName,
		}, nil
	}

	// 5. Project-embedded encrypted credentials (.gvc/credentials.enc)
	var sealErr error
	if remote.RepoRoot != "" {
		if creds, err := resolveGDriveFromSealed(remote); err == nil && creds != nil {
			return creds, nil
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			sealErr = err
		}
	}

	// 6. External credential_helper (optional pluggable JSON protocol)
	if helper := firstNonEmpty(remote.CredentialHelper, os.Getenv("GVC_CREDENTIAL_HELPER")); helper != "" {
		raw, err := runCredentialHelper(ctx, helper, remote, "gdrive")
		if err != nil {
			return nil, err
		}
		return parseGDriveJSON(raw, remote, "helper:"+helper)
	}

	// 7. Google Application Default Credentials + local cached OAuth files
	for _, p := range localGDriveCacheCandidates(remote) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		creds, err := parseGDriveJSON(data, remote, "file:"+p)
		if err == nil {
			return creds, nil
		}
	}

	if sealErr != nil {
		return nil, sealErr
	}
	return nil, errors.New("no Google Drive credentials found; commit .gvc/credentials.enc (`gvc auth seal`), run `gvc auth login gdrive`, or set GVC_PASSWORD / GVC_KEY / GOOGLE_APPLICATION_CREDENTIALS")
}

// ResolveS3 resolves S3-compatible credentials using standard AWS/S3 sources:
//  1. AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (+ AWS_SESSION_TOKEN, AWS_ENDPOINT_URL, AWS_REGION)
//  2. External credential_helper (remote.credential_helper or GVC_CREDENTIAL_HELPER)
//  3. Shared AWS credentials file (~/.aws/credentials or AWS_SHARED_CREDENTIALS_FILE)
//  4. Remote config fields (access_key_id / secret_access_key)
func ResolveS3(ctx context.Context, remote *dvc.RemoteConfig) (*S3Credentials, error) {
	if remote == nil {
		remote = &dvc.RemoteConfig{}
	}

	// 1. Standard AWS environment variables
	if ak := strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID")); ak != "" {
		sk := strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY"))
		if sk == "" {
			return nil, errors.New("AWS_ACCESS_KEY_ID is set without AWS_SECRET_ACCESS_KEY")
		}
		return &S3Credentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			SessionToken:    strings.TrimSpace(os.Getenv("AWS_SESSION_TOKEN")),
			EndpointURL:     firstNonEmpty(os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL),
			Region:          firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1"),
			Source:          "env:AWS_ACCESS_KEY_ID",
		}, nil
	}

	// 2. Project-embedded encrypted credentials (.gvc/credentials.enc)
	var sealErr error
	if remote.RepoRoot != "" {
		if creds, err := resolveS3FromSealed(remote); err == nil && creds != nil {
			return creds, nil
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			sealErr = err
		}
	}

	// 3. External credential_helper
	if helper := firstNonEmpty(remote.CredentialHelper, os.Getenv("GVC_CREDENTIAL_HELPER")); helper != "" {
		raw, err := runCredentialHelper(ctx, helper, remote, "s3")
		if err != nil {
			return nil, err
		}
		var parsed struct {
			AccessKeyID     string `json:"access_key_id"`
			AWSAccessKeyID  string `json:"aws_access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
			AWSSecretKey    string `json:"aws_secret_access_key"`
			SessionToken    string `json:"session_token"`
			AWSSessionToken string `json:"aws_session_token"`
			EndpointURL     string `json:"endpoint_url"`
			EndpointURLAlt  string `json:"endpointurl"`
			Region          string `json:"region"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse S3 credentials from helper %q: %w", helper, err)
		}
		ak := firstNonEmpty(parsed.AccessKeyID, parsed.AWSAccessKeyID)
		sk := firstNonEmpty(parsed.SecretAccessKey, parsed.AWSSecretKey)
		if ak == "" || sk == "" {
			return nil, fmt.Errorf("helper %q did not return access_key_id and secret_access_key", helper)
		}
		return &S3Credentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			SessionToken:    firstNonEmpty(parsed.SessionToken, parsed.AWSSessionToken),
			EndpointURL:     firstNonEmpty(parsed.EndpointURL, parsed.EndpointURLAlt, os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL),
			Region:          firstNonEmpty(parsed.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1"),
			Source:          "helper:" + helper,
		}, nil
	}

	// 3. Standard ~/.aws/credentials
	if shared, _, err := loadAWSSharedCredentials(remote.Profile); err == nil {
		shared.EndpointURL = firstNonEmpty(shared.EndpointURL, os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL)
		shared.Region = firstNonEmpty(shared.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1")
		return shared, nil
	}

	// 4. Local gvc saved S3 credentials (~/.config/gvc/s3/<profile>.json)
	if p, err := S3CredsPath(remote.Profile); err == nil {
		if data, err := os.ReadFile(p); err == nil {
			var c S3Credentials
			if err := json.Unmarshal(data, &c); err == nil && c.AccessKeyID != "" && c.SecretAccessKey != "" {
				c.EndpointURL = firstNonEmpty(c.EndpointURL, os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL)
				c.Region = firstNonEmpty(c.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1")
				c.Source = "file:" + p
				return &c, nil
			}
		}
	}

	// 5. Remote config fields
	if remote.AccessKeyID != "" && remote.SecretAccessKey != "" {
		return &S3Credentials{
			AccessKeyID:     remote.AccessKeyID,
			SecretAccessKey: remote.SecretAccessKey,
			SessionToken:    remote.SessionToken,
			EndpointURL:     firstNonEmpty(os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL),
			Region:          firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1"),
			Source:          "config",
		}, nil
	}

	if sealErr != nil {
		return nil, sealErr
	}
	return nil, errors.New("no S3 credentials found; commit .gvc/credentials.enc (`gvc auth seal`), set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or run `gvc auth login s3`")
}

func resolveGDriveFromSealed(remote *dvc.RemoteConfig) (*GDriveCredentials, error) {
	payload, _, _, source, err := seal.AutoUnsealOrPrompt(remote.RepoRoot)
	if err != nil {
		return nil, err
	}
	entry, ok := lookupSealedRemote(payload, remote.Name, "gdrive")
	if !ok {
		return nil, nil
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	return parseGDriveJSON(raw, remote, source)
}

func resolveS3FromSealed(remote *dvc.RemoteConfig) (*S3Credentials, error) {
	payload, _, _, source, err := seal.AutoUnsealOrPrompt(remote.RepoRoot)
	if err != nil {
		return nil, err
	}
	entry, ok := lookupSealedRemote(payload, remote.Name, "s3")
	if !ok {
		return nil, nil
	}
	if entry.AccessKeyID == "" || entry.SecretAccessKey == "" {
		return nil, fmt.Errorf("sealed remote %q missing access_key_id or secret_access_key", remote.Name)
	}
	return &S3Credentials{
		AccessKeyID:     entry.AccessKeyID,
		SecretAccessKey: entry.SecretAccessKey,
		SessionToken:    entry.SessionToken,
		EndpointURL:     firstNonEmpty(entry.EndpointURL, os.Getenv("AWS_ENDPOINT_URL"), remote.EndpointURL),
		Region:          firstNonEmpty(entry.Region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), remote.Region, "us-east-1"),
		Source:          source,
	}, nil
}

func lookupSealedRemote(payload *seal.Payload, name, scheme string) (seal.RemoteEntry, bool) {
	if payload == nil || len(payload.Remotes) == 0 {
		return seal.RemoteEntry{}, false
	}
	if name != "" {
		if e, ok := payload.Remotes[name]; ok {
			return e, true
		}
	}
	// Fallback: if only one remote of matching scheme exists, use it
	var matched *seal.RemoteEntry
	for _, e := range payload.Remotes {
		if e.Scheme == scheme || e.Scheme == "" {
			if matched != nil {
				return seal.RemoteEntry{}, false
			}
			cp := e
			matched = &cp
		}
	}
	if matched != nil {
		return *matched, true
	}
	return seal.RemoteEntry{}, false
}

func parseGDriveInputOrFile(val string, remote *dvc.RemoteConfig, source string) (*GDriveCredentials, error) {
	if strings.HasPrefix(val, "{") {
		return parseGDriveJSON([]byte(val), remote, source)
	}
	return parseGDriveFile(val, remote, source)
}

func parseGDriveFile(path string, remote *dvc.RemoteConfig, source string) (*GDriveCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Google Drive credentials (%s: %s): %w", source, path, err)
	}
	return parseGDriveJSON(data, remote, source)
}

func parseGDriveJSON(raw []byte, remote *dvc.RemoteConfig, source string) (*GDriveCredentials, error) {
	var envelope struct {
		Type         string `json:"type"`
		AccessToken  string `json:"access_token"`
		ExpiresAt    string `json:"expires_at"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RefreshToken string `json:"refresh_token"`
		ClientEmail  string `json:"client_email"`
		PrivateKey   string `json:"private_key"`
		TokenURI     string `json:"token_uri"`
		ProjectID    string `json:"project_id"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("parse Google Drive credentials (%s): %w", source, err)
	}

	// Mode A: Google Service Account JSON
	if envelope.Type == "service_account" || (envelope.ClientEmail != "" && envelope.PrivateKey != "") {
		if envelope.ClientEmail == "" || envelope.PrivateKey == "" {
			return nil, fmt.Errorf("service account credentials (%s) missing client_email or private_key", source)
		}
		return &GDriveCredentials{
			ServiceAccount: &ServiceAccountKey{
				Type:        "service_account",
				ProjectID:   envelope.ProjectID,
				ClientEmail: envelope.ClientEmail,
				PrivateKey:  envelope.PrivateKey,
				TokenURI:    envelope.TokenURI,
			},
			Source: source,
		}, nil
	}

	// Mode B: Direct short-lived access_token
	if envelope.AccessToken != "" && envelope.RefreshToken == "" {
		var exp time.Time
		if envelope.ExpiresAt != "" {
			if parsed, err := time.Parse(time.RFC3339, envelope.ExpiresAt); err == nil {
				exp = parsed
			}
		}
		return &GDriveCredentials{
			AccessToken: envelope.AccessToken,
			ExpiresAt:   exp,
			Source:      source,
		}, nil
	}

	// Mode C: OAuth2 refresh_token (+ client_id/client_secret, falling back to remote config)
	cid := firstNonEmpty(envelope.ClientID, remote.GDriveClientID)
	sec := firstNonEmpty(envelope.ClientSecret, remote.GDriveClientSecret)
	if cid != "" && sec != "" && envelope.RefreshToken != "" {
		return &GDriveCredentials{
			ClientID:     cid,
			ClientSecret: sec,
			RefreshToken: envelope.RefreshToken,
			Source:       source,
		}, nil
	}

	return nil, fmt.Errorf("Google Drive credentials (%s) must contain a service_account key, access_token, or client_id+client_secret+refresh_token", source)
}

func runCredentialHelper(ctx context.Context, helper string, remote *dvc.RemoteConfig, scheme string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", helper)
	cmd.Env = append(os.Environ(),
		"GVC_PROTOCOL_VERSION=1",
		"GVC_REMOTE_NAME="+remote.Name,
		"GVC_REMOTE_URL="+remote.URL,
		"GVC_REMOTE_SCHEME="+scheme,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("credential_helper %q failed: %w: %s", helper, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func localGDriveCacheCandidates(remote *dvc.RemoteConfig) []string {
	var paths []string
	if remote.GDriveUserCredsFile != "" {
		paths = append(paths, remote.GDriveUserCredsFile)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return paths
	}
	// Standard Google Application Default Credentials (gcloud auth application-default login)
	paths = append(paths, filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"))

	profile := firstNonEmpty(remote.Profile, "default")
	paths = append(paths, filepath.Join(home, ".config", "gvc", "gdrive", profile+".json"))
	if remote.GDriveClientID != "" {
		paths = append(paths,
			filepath.Join(home, "Library", "Caches", "pydrive2fs", remote.GDriveClientID, profile+".json"),
			filepath.Join(home, ".cache", "pydrive2fs", remote.GDriveClientID, profile+".json"),
		)
	}
	return paths
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
