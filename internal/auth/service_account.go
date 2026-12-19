package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const (
	DefaultGoogleTokenURI = "https://oauth2.googleapis.com/token"
	DefaultGDriveScope    = "https://www.googleapis.com/auth/drive"
)

// ServiceAccountKey represents a standard Google Cloud Service Account JSON key.
type ServiceAccountKey struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id,omitempty"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri,omitempty"`
}

// EffectiveTokenURI returns the key's token_uri or Google's default OAuth2 token endpoint.
func (k *ServiceAccountKey) EffectiveTokenURI() string {
	if k != nil && k.TokenURI != "" {
		return k.TokenURI
	}
	return DefaultGoogleTokenURI
}

// SignJWT creates a standard RS256 JWT assertion for Google OAuth2
// (grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer) with zero external dependencies.
func (k *ServiceAccountKey) SignJWT(scope string, now time.Time) (string, error) {
	if k == nil {
		return "", errors.New("nil service account key")
	}
	if k.ClientEmail == "" || k.PrivateKey == "" {
		return "", errors.New("service account key missing client_email or private_key")
	}
	if scope == "" {
		scope = DefaultGDriveScope
	}
	priv, err := parseRSAPrivateKey([]byte(k.PrivateKey))
	if err != nil {
		return "", fmt.Errorf("parse service account private_key: %w", err)
	}

	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	})
	iat := now.Unix()
	claimJSON, _ := json.Marshal(map[string]any{
		"iss":   k.ClientEmail,
		"scope": scope,
		"aud":   k.EffectiveTokenURI(),
		"iat":   iat,
		"exp":   iat + 3600,
	})

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign service account jwt: %w", err)
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected RSA private key, got %T", key)
		}
		return rsaKey, nil
	}
	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rsaKey, nil
	}
	return nil, errors.New("unsupported private key encoding (expected PKCS#8 or PKCS#1 RSA)")
}
