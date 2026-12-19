package dvc

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config represents merged DVC/GVC repository configuration.
type Config struct {
	RepoRoot string
	Core     CoreConfig
	Cache    CacheConfig
	Remotes  map[string]*RemoteConfig
}

// CoreConfig holds [core] settings.
type CoreConfig struct {
	Remote           string
	CredentialHelper string
}

// CacheConfig holds [cache] settings.
type CacheConfig struct {
	Dir  string
	Type string
}

// RemoteConfig holds ['remote "<name>"'] settings, supporting both standard DVC
// keys and GVC zero-init auth extensions.
type RemoteConfig struct {
	RepoRoot string
	Name     string
	URL      string

	// Google Drive (DVC-compatible)
	Profile                 string
	GDriveClientID          string
	GDriveClientSecret      string
	GDriveUserCredsFile     string
	GDriveUseServiceAccount bool
	GDriveServiceAccount    string

	// S3 / R2 (DVC-compatible)
	EndpointURL     string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string

	// GVC extensions (safe to commit in .dvc/config)
	CredentialHelper string
	Proxy            string

	Extra map[string]string
}

// FindRepoRoot walks upward from start looking for .dvc, .gvc, or .git.
func FindRepoRoot(start string) (string, error) {
	abs, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	cur := abs
	for {
		for _, marker := range []string{".dvc", ".gvc"} {
			if st, err := os.Stat(filepath.Join(cur, marker)); err == nil && st.IsDir() {
				return cur, nil
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// Fallback to .git root if .dvc/.gvc not initialized yet.
	cur = abs
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return "", fmt.Errorf("not inside a dvc/gvc or git repository (started from %s)", start)
}

// LoadConfig loads and merges global (~/.config/gvc/config), repo (.dvc/config,
// .gvc/config), and local (.dvc/config.local, .gvc/config.local) configs in
// ascending precedence order.
func LoadConfig(repoRoot string) (*Config, error) {
	cfg := &Config{
		RepoRoot: repoRoot,
		Remotes:  make(map[string]*RemoteConfig),
	}

	var paths []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".config", "gvc", "config"))
	}
	if repoRoot != "" {
		paths = append(paths,
			filepath.Join(repoRoot, ".dvc", "config"),
			filepath.Join(repoRoot, ".gvc", "config"),
			filepath.Join(repoRoot, ".dvc", "config.local"),
			filepath.Join(repoRoot, ".gvc", "config.local"),
		)
	}

	for _, p := range paths {
		if err := mergeConfigFile(cfg, p); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// DefaultRemote returns the requested remote by name, or core.remote if name is empty.
func (c *Config) DefaultRemote(name string) (*RemoteConfig, error) {
	if name == "" {
		name = c.Core.Remote
	}
	if name == "" {
		if len(c.Remotes) == 1 {
			for _, r := range c.Remotes {
				return r, nil
			}
		}
		return nil, errors.New("no default remote configured (run `gvc init <remote-url>` or `gvc remote add -d <name> <url>`, or pass -r <name>)")
	}
	r, ok := c.Remotes[name]
	if !ok {
		return nil, fmt.Errorf("remote %q not found in config", name)
	}
	if strings.TrimSpace(r.URL) == "" {
		return nil, fmt.Errorf("remote %q has empty url", name)
	}
	cp := *r
	cp.RepoRoot = c.RepoRoot
	if cp.CredentialHelper == "" && c.Core.CredentialHelper != "" {
		cp.CredentialHelper = c.Core.CredentialHelper
	}
	return &cp, nil
}

// NormalizeRemoteURL accepts either canonical remote URLs (gdrive://<id>, s3://<bucket>)
// or pasted Google Drive folder links (https://drive.google.com/drive/folders/<id>)
// and returns the canonical DVC-compatible remote URL.
func NormalizeRemoteURL(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "https://drive.google.com/") || strings.HasPrefix(s, "http://drive.google.com/") {
		// Strip query string and fragment
		if idx := strings.IndexAny(s, "?#"); idx >= 0 {
			s = s[:idx]
		}
		const marker = "/folders/"
		if idx := strings.Index(s, marker); idx >= 0 {
			rest := strings.Trim(s[idx+len(marker):], "/")
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			if rest != "" {
				return "gdrive://" + rest
			}
		}
	}
	return s
}

func mergeConfigFile(cfg *Config, path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	var section string
	var remoteName string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			header := strings.TrimSpace(line[1 : len(line)-1])
			section, remoteName = parseSectionHeader(header)
			if section == "remote" && remoteName != "" {
				if _, ok := cfg.Remotes[remoteName]; !ok {
					cfg.Remotes[remoteName] = &RemoteConfig{
						Name:  remoteName,
						Extra: make(map[string]string),
					}
				}
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := unquoteConfigValue(strings.TrimSpace(line[eq+1:]))

		switch section {
		case "core":
			switch key {
			case "remote":
				cfg.Core.Remote = val
			case "credential_helper":
				cfg.Core.CredentialHelper = val
			}
		case "cache":
			switch key {
			case "dir":
				cfg.Cache.Dir = val
			case "type":
				cfg.Cache.Type = val
			}
		case "remote":
			if remoteName == "" {
				continue
			}
			r := cfg.Remotes[remoteName]
			applyRemoteKey(r, key, val)
		}
	}
	return scanner.Err()
}

// parseSectionHeader handles both DVC's quoted `'remote "assets"'` and standard
// `remote "assets"` or `core` headers.
func parseSectionHeader(header string) (section, name string) {
	h := strings.TrimSpace(header)
	if len(h) >= 2 && ((h[0] == '\'' && h[len(h)-1] == '\'') || (h[0] == '"' && h[len(h)-1] == '"')) {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	lower := strings.ToLower(h)
	if strings.HasPrefix(lower, "remote ") {
		rest := strings.TrimSpace(h[len("remote "):])
		rest = strings.Trim(rest, `"'`)
		return "remote", rest
	}
	return lower, ""
}

func unquoteConfigValue(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

func applyRemoteKey(r *RemoteConfig, key, val string) {
	switch key {
	case "url":
		r.URL = val
	case "profile":
		r.Profile = val
	case "gdrive_client_id":
		r.GDriveClientID = val
	case "gdrive_client_secret":
		r.GDriveClientSecret = val
	case "gdrive_user_credentials_file":
		r.GDriveUserCredsFile = val
	case "gdrive_use_service_account":
		r.GDriveUseServiceAccount = strings.EqualFold(val, "true") || val == "1"
	case "gdrive_service_account_json_file_path":
		r.GDriveServiceAccount = val
	case "endpointurl":
		r.EndpointURL = val
	case "region":
		r.Region = val
	case "access_key_id":
		r.AccessKeyID = val
	case "secret_access_key":
		r.SecretAccessKey = val
	case "session_token":
		r.SessionToken = val
	case "credential_helper":
		r.CredentialHelper = val
	case "proxy":
		r.Proxy = val
	default:
		r.Extra[key] = val
	}
}

// WriteRemoteConfig writes or updates a remote entry in .dvc/config (or config.local).
func WriteRemoteConfig(configPath string, setDefault bool, r *RemoteConfig) error {
	existing := ""
	if data, err := os.ReadFile(configPath); err == nil {
		existing = string(data)
	}
	var b strings.Builder
	if existing != "" {
		b.WriteString(strings.TrimRight(existing, "\n"))
		b.WriteString("\n")
	}
	if setDefault && !strings.Contains(existing, "[core]") {
		b.WriteString("[core]\n")
		fmt.Fprintf(&b, "    remote = %s\n", r.Name)
	}
	fmt.Fprintf(&b, "['remote \"%s\"']\n", r.Name)
	if r.URL != "" {
		fmt.Fprintf(&b, "    url = %s\n", r.URL)
	}
	if r.EndpointURL != "" {
		fmt.Fprintf(&b, "    endpointurl = %s\n", r.EndpointURL)
	}
	if r.Region != "" {
		fmt.Fprintf(&b, "    region = %s\n", r.Region)
	}
	if r.CredentialHelper != "" {
		fmt.Fprintf(&b, "    credential_helper = %s\n", r.CredentialHelper)
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(configPath, []byte(b.String()), 0o644)
}
