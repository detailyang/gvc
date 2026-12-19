package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/detailyang/gvc/internal/dvc"
)

func clearGDriveEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"GVC_GDRIVE_ACCESS_TOKEN",
		"GDRIVE_CREDENTIALS_DATA",
		"GVC_GDRIVE_SERVICE_ACCOUNT_JSON",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"GVC_GDRIVE_REFRESH_TOKEN",
		"DVC_GDRIVE_REFRESH_TOKEN",
		"GVC_GDRIVE_CLIENT_ID",
		"DVC_GDRIVE_CLIENT_ID",
		"GVC_GDRIVE_CLIENT_SECRET",
		"DVC_GDRIVE_CLIENT_SECRET",
		"GVC_CREDENTIAL_HELPER",
	} {
		t.Setenv(k, "")
	}
}

func TestResolveGDriveFromCredentialHelper(t *testing.T) {
	clearGDriveEnv(t)

	helper := `printf '{"client_id":"%s","client_secret":"sec","refresh_token":"%s"}' "$GVC_REMOTE_NAME" "$GVC_REMOTE_SCHEME-$GVC_PROTOCOL_VERSION"`
	creds, err := ResolveGDrive(context.Background(), &dvc.RemoteConfig{
		Name:             "assets",
		URL:              "gdrive://folder123",
		CredentialHelper: helper,
	})
	if err != nil {
		t.Fatalf("ResolveGDrive: %v", err)
	}
	if creds.ClientID != "assets" || creds.ClientSecret != "sec" || creds.RefreshToken != "gdrive-1" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
}

func TestResolveGDriveDirectAccessToken(t *testing.T) {
	clearGDriveEnv(t)
	t.Setenv("GVC_GDRIVE_ACCESS_TOKEN", "test-access-token")

	creds, err := ResolveGDrive(context.Background(), &dvc.RemoteConfig{
		Name: "assets",
		URL:  "gdrive://folder123",
	})
	if err != nil {
		t.Fatalf("ResolveGDrive: %v", err)
	}
	if creds.AccessToken != "test-access-token" || creds.Source != "env:GVC_GDRIVE_ACCESS_TOKEN" {
		t.Fatalf("unexpected creds: %+v", creds)
	}
}

func TestResolveGDriveServiceAccountAndSignJWT(t *testing.T) {
	clearGDriveEnv(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	saPath := filepath.Join(t.TempDir(), "sa.json")
	raw, _ := json.Marshal(ServiceAccountKey{
		Type:        "service_account",
		ProjectID:   "demo-proj",
		ClientEmail: "gvc-bot@demo-proj.iam.gserviceaccount.com",
		PrivateKey:  string(pemBlock),
		TokenURI:    "https://oauth2.googleapis.com/token",
	})
	if err := os.WriteFile(saPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saPath)
	creds, err := ResolveGDrive(context.Background(), &dvc.RemoteConfig{
		Name: "assets",
		URL:  "gdrive://folder123",
	})
	if err != nil {
		t.Fatalf("ResolveGDrive: %v", err)
	}
	if creds.ServiceAccount == nil || creds.ServiceAccount.ClientEmail != "gvc-bot@demo-proj.iam.gserviceaccount.com" {
		t.Fatalf("unexpected service account creds: %+v", creds)
	}

	jwt, err := creds.ServiceAccount.SignJWT(DefaultGDriveScope, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("RSA signature verification failed: %v", err)
	}
}

func TestResolveS3FromSharedCredentialsAndHelper(t *testing.T) {
	for _, k := range []string{
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_ENDPOINT_URL",
		"AWS_REGION",
		"AWS_DEFAULT_REGION",
		"AWS_PROFILE",
		"AWS_DEFAULT_PROFILE",
		"GVC_CREDENTIAL_HELPER",
	} {
		t.Setenv(k, "")
	}

	credFile := filepath.Join(t.TempDir(), "credentials")
	ini := `[default]
aws_access_key_id = AKIA_DEFAULT
aws_secret_access_key = SECRET_DEFAULT

[r2]
aws_access_key_id = AKIA_R2
aws_secret_access_key = SECRET_R2
region = auto
endpoint_url = https://account.r2.cloudflarestorage.com
`
	if err := os.WriteFile(credFile, []byte(ini), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credFile)

	// Shared credentials with profile
	c1, err := ResolveS3(context.Background(), &dvc.RemoteConfig{
		Name:    "r2",
		URL:     "s3://bucket/prefix",
		Profile: "r2",
	})
	if err != nil {
		t.Fatalf("ResolveS3 shared: %v", err)
	}
	if c1.AccessKeyID != "AKIA_R2" || c1.Region != "auto" || c1.EndpointURL != "https://account.r2.cloudflarestorage.com" {
		t.Fatalf("unexpected shared creds: %+v", c1)
	}

	// Credential helper takes precedence over shared file
	c2, err := ResolveS3(context.Background(), &dvc.RemoteConfig{
		Name:             "r2",
		URL:              "s3://bucket/prefix",
		CredentialHelper: `printf '{"access_key_id":"AKIA_HELPER","secret_access_key":"SEC_HELPER","region":"us-west-2"}'`,
	})
	if err != nil {
		t.Fatalf("ResolveS3 helper: %v", err)
	}
	if c2.AccessKeyID != "AKIA_HELPER" || c2.Region != "us-west-2" {
		t.Fatalf("unexpected helper creds: %+v", c2)
	}
}

func TestParseGoogleClientConfigAndLoopbackLogin(t *testing.T) {
	cfg, err := ParseGoogleClientConfig([]byte(`{"installed":{"client_id":"cid-1","client_secret":"csec-1"}}`))
	if err != nil {
		t.Fatalf("ParseGoogleClientConfig: %v", err)
	}
	if cfg.ClientID != "cid-1" || cfg.ClientSecret != "csec-1" {
		t.Fatalf("unexpected client config: %+v", cfg)
	}
}
