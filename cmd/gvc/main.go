package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/detailyang/gvc/internal/auth"
	"github.com/detailyang/gvc/internal/cache"
	"github.com/detailyang/gvc/internal/engine"
	"github.com/detailyang/gvc/internal/gvc"
	"github.com/detailyang/gvc/internal/proxy"
	"github.com/detailyang/gvc/internal/remote"
	"github.com/detailyang/gvc/internal/seal"
)

var version = "0.1.0-dev"

type globalFlags struct {
	remoteName string
	proxyURL   string
	noProxy    bool
	jobs       int
	cwd        string
	quiet      bool
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "gvc: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}

	var gf globalFlags
	fs := flag.NewFlagSet("gvc", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&gf.remoteName, "r", "", "remote name (defaults to [core] remote)")
	fs.StringVar(&gf.remoteName, "remote", "", "remote name (defaults to [core] remote)")
	fs.StringVar(&gf.proxyURL, "proxy", "", "explicit proxy URL (overrides env and macOS system proxy)")
	fs.BoolVar(&gf.noProxy, "no-proxy", false, "disable proxy auto-detection")
	fs.IntVar(&gf.jobs, "j", 4, "concurrent transfer workers")
	fs.StringVar(&gf.cwd, "C", "", "run as if started in DIR")
	fs.BoolVar(&gf.quiet, "q", false, "suppress non-error status output")
	fs.Usage = printUsage

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		printUsage()
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	if gf.cwd != "" {
		if err := os.Chdir(gf.cwd); err != nil {
			return fmt.Errorf("chdir %s: %w", gf.cwd, err)
		}
		gf.cwd = ""
	}

	switch cmd {
	case "version", "--version":
		fmt.Printf("gvc %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	case "init":
		return cmdInit(gf, cmdArgs)
	case "auth":
		return cmdAuth(gf, cmdArgs)
	case "add":
		return cmdAdd(gf, cmdArgs)
	case "remove", "rm":
		return cmdRemove(gf, cmdArgs)
	case "push":
		return cmdPush(gf, cmdArgs)
	case "pull":
		return cmdPull(gf, cmdArgs)
	case "fetch":
		return cmdFetch(gf, cmdArgs)
	case "checkout":
		return cmdCheckout(gf, cmdArgs)
	case "fsck":
		return cmdFSCK(gf, cmdArgs)
	case "gc":
		return cmdGC(gf, cmdArgs)
	case "status":
		return cmdStatus(gf, cmdArgs)
	case "check":
		return cmdCheck(gf)
	case "list-url":
		return cmdListURL(gf, cmdArgs)
	case "remote":
		return cmdRemote(gf, cmdArgs)
	case "doctor":
		return cmdDoctor(gf)
	default:
		return fmt.Errorf("unknown command %q (run `gvc help`)", cmd)
	}
}

func startDir(gf globalFlags) (string, error) {
	if gf.cwd != "" {
		return filepath.Abs(gf.cwd)
	}
	return os.Getwd()
}

// parseArgs parses flags even when they appear after positional arguments,
// (`gvc init s3://bucket --endpoint-url ...`). Go's flag package
// stops at the first non-flag argument, which silently dropped such options.
func parseArgs(fs *flag.FlagSet, args []string) error {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			positional = append(positional, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		if name == "" {
			positional = append(positional, a)
			continue
		}
		if strings.ContainsRune(name, '=') {
			flags = append(flags, a)
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			// Unknown flag: let fs.Parse report it.
			flags = append(flags, a)
			continue
		}
		flags = append(flags, a)
		if _, isBool := f.Value.(interface{ IsBoolFlag() bool }); isBool {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	combined := make([]string, 0, len(flags)+1+len(positional))
	combined = append(combined, flags...)
	combined = append(combined, "--")
	combined = append(combined, positional...)
	return fs.Parse(combined)
}

// cacheType resolves the checkout strategy: GVC_CACHE_TYPE is overridden by
// [cache] type from repo config when set.
func cacheType(cfg *gvc.Config) string {
	t := strings.TrimSpace(os.Getenv("GVC_CACHE_TYPE"))
	if cfg != nil && strings.TrimSpace(cfg.Cache.Type) != "" {
		t = strings.TrimSpace(cfg.Cache.Type)
	}
	return t
}

// supportedRemoteURL reports whether raw can be used as a gvc remote.
func supportedRemoteURL(raw string) bool {
	return strings.HasPrefix(raw, "gdrive://") || strings.HasPrefix(raw, "s3://") || remote.IsLocalURL(raw)
}

// addCommonFlags registers the global flags on a subcommand FlagSet so they
// can also be given after the subcommand (e.g. `gvc status x.gvc -q`).
func addCommonFlags(fs *flag.FlagSet, gf *globalFlags) {
	fs.StringVar(&gf.remoteName, "r", gf.remoteName, "remote name")
	fs.StringVar(&gf.remoteName, "remote", gf.remoteName, "remote name")
	fs.IntVar(&gf.jobs, "j", gf.jobs, "concurrent transfer workers")
	fs.IntVar(&gf.jobs, "jobs", gf.jobs, "concurrent transfer workers")
	fs.StringVar(&gf.proxyURL, "proxy", gf.proxyURL, "explicit proxy URL")
	fs.BoolVar(&gf.noProxy, "no-proxy", gf.noProxy, "disable proxy auto-detection")
	fs.BoolVar(&gf.quiet, "q", gf.quiet, "suppress non-error status output")
}

func openLocalEngine(gf globalFlags) (*engine.Engine, *gvc.Config, error) {
	dir, err := startDir(gf)
	if err != nil {
		return nil, nil, err
	}
	root, err := gvc.FindRepoRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := gvc.LoadConfig(root)
	if err != nil {
		return nil, nil, err
	}
	store := cache.Open(root, cfg.Cache.Dir)
	store.SetType(cacheType(cfg))
	eng := &engine.Engine{
		RepoRoot: root,
		Cache:    store,
		Jobs:     gf.jobs,
		Out:      os.Stdout,
	}
	if gf.quiet {
		eng.Out = nil
	}
	return eng, cfg, nil
}

func attachRemote(ctx context.Context, eng *engine.Engine, cfg *gvc.Config, gf globalFlags) error {
	rc, err := cfg.DefaultRemote(gf.remoteName)
	if err != nil {
		return err
	}
	httpClient := &http.Client{}
	if !remote.IsLocalURL(rc.URL) {
		resProxy, err := proxy.Resolve(gf.proxyURL, rc.Proxy, gf.noProxy)
		if err != nil {
			return err
		}
		if resProxy != nil {
			if err := resProxy.Probe(3 * time.Second); err != nil {
				return err
			}
			if !gf.quiet {
				fmt.Fprintf(os.Stderr, "gvc: proxy %s (%s)\n", resProxy.URL.String(), resProxy.Source)
			}
		}
		httpClient = proxy.NewHTTPClient(resProxy)
	}
	backend, err := remote.Open(ctx, rc, httpClient)
	if err != nil {
		return err
	}
	eng.Remote = backend
	return nil
}

func cmdInit(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	remoteName := fs.String("name", "origin", "remote name when passing a remote URL")
	endpoint := fs.String("endpoint-url", "", "custom S3/R2 endpoint URL")
	region := fs.String("region", "", "S3/R2 region")
	credHelper := fs.String("credential-helper", "", "external command outputting credentials JSON to stdout")
	provider := fs.String("provider", "", "choose storage provider interactively: gdrive, s3, local, or none")
	interactive := fs.Bool("i", false, "prompt for storage provider and remote details")
	fs.BoolVar(interactive, "interactive", false, "prompt for storage provider and remote details")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	dir, err := startDir(gf)
	if err != nil {
		return err
	}
	gvcDir := filepath.Join(dir, ".gvc")
	if err := os.MkdirAll(gvcDir, 0o755); err != nil {
		return err
	}
	gi := filepath.Join(gvcDir, ".gitignore")
	if _, err := os.Stat(gi); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(gi, []byte("/tmp\n/cache\n/config.local\n"), 0o644); err != nil {
			return err
		}
	}
	cfgPath := filepath.Join(gvcDir, "config")
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(cfgPath, []byte(""), 0o644); err != nil {
			return err
		}
	}

	var rc *gvc.RemoteConfig
	prompted := false
	if fs.NArg() > 0 {
		rawURL := gvc.NormalizeRemoteURL(fs.Arg(0))
		if !supportedRemoteURL(rawURL) {
			return fmt.Errorf("unsupported remote URL %q (expected gdrive://<folder_id>, a Google Drive folder URL, s3://<bucket>, or a local directory path)", fs.Arg(0))
		}
		rc = &gvc.RemoteConfig{
			Name:             *remoteName,
			URL:              rawURL,
			EndpointURL:      *endpoint,
			Region:           *region,
			CredentialHelper: *credHelper,
		}
	} else if strings.TrimSpace(*provider) != "" || *interactive || (!seal.IsCI() && stdinIsTTY()) {
		prompted = true
		var err error
		rc, err = promptInitRemote(*remoteName, *provider)
		if err != nil {
			return err
		}
		if rc != nil {
			if rc.EndpointURL == "" {
				rc.EndpointURL = *endpoint
			}
			if rc.Region == "" {
				rc.Region = *region
			}
			if rc.CredentialHelper == "" {
				rc.CredentialHelper = *credHelper
			}
			if !supportedRemoteURL(rc.URL) {
				return fmt.Errorf("unsupported remote URL %q", rc.URL)
			}
		}
	}

	if rc != nil {
		if err := gvc.WriteRemoteConfig(cfgPath, true, rc); err != nil {
			return err
		}
		if !gf.quiet {
			fmt.Printf("Initialized gvc repository in %s with default remote %s -> %s\n", gvcDir, rc.Name, rc.URL)
			if prompted {
				printInitNextSteps(rc)
			}
		}
		return nil
	}

	if !gf.quiet {
		fmt.Printf("Initialized gvc repository in %s\n", gvcDir)
	}
	return nil
}

func cmdAuth(gf globalFlags, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: gvc auth <login|seal|unlock|export|grant|recipients|status|logout> ...")
	}
	switch args[0] {
	case "login":
		return cmdAuthLogin(gf, args[1:])
	case "seal":
		return cmdAuthSeal(gf, args[1:])
	case "unlock":
		return cmdAuthUnlock(gf, args[1:])
	case "export":
		return cmdAuthExport(gf, args[1:])
	case "grant":
		return cmdAuthGrant(gf, args[1:])
	case "recipients":
		return cmdAuthRecipients(gf)
	case "status":
		return cmdAuthStatus(gf)
	case "logout":
		return cmdAuthLogout(gf, args[1:])
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected login, seal, unlock, export, grant, recipients, status, or logout)", args[0])
	}
}

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdAuthSeal(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth seal", flag.ContinueOnError)
	var sshPubs stringListFlag
	fs.Var(&sshPubs, "ssh", "SSH Ed25519 public key file path (repeatable, optional)")
	genKey := fs.Bool("generate-key", false, "generate a random CI master key (gvc-key-...)")
	passwordFlag := fs.String("password", "", "explicit repository password (non-interactive)")
	keyFlag := fs.String("key", "", "explicit master key or passphrase")
	fromFile := fs.String("from-file", "", "read credentials JSON directly from file instead of resolving active auth")
	label := fs.String("label", "", "optional label for the key/passphrase recipient")
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	rc, err := cfg.DefaultRemote(gf.remoteName)
	if err != nil {
		return err
	}

	var entry seal.RemoteEntry
	switch {
	case strings.HasPrefix(rc.URL, "gdrive://"):
		entry.Scheme = "gdrive"
		if *fromFile != "" {
			raw, err := os.ReadFile(*fromFile)
			if err != nil {
				return fmt.Errorf("read --from-file: %w", err)
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				return fmt.Errorf("parse --from-file JSON: %w", err)
			}
			entry.Scheme = "gdrive"
		} else {
			creds, err := auth.ResolveGDrive(ctx, rc)
			if err != nil {
				return fmt.Errorf("resolve current gdrive credentials to seal: %w", err)
			}
			if creds.ServiceAccount != nil {
				entry.Type = "service_account"
				entry.ClientEmail = creds.ServiceAccount.ClientEmail
				entry.PrivateKey = creds.ServiceAccount.PrivateKey
				entry.TokenURI = creds.ServiceAccount.TokenURI
			} else if creds.RefreshToken != "" {
				entry.ClientID = creds.ClientID
				entry.ClientSecret = creds.ClientSecret
				entry.RefreshToken = creds.RefreshToken
			} else {
				entry.AccessToken = creds.AccessToken
			}
		}
	case strings.HasPrefix(rc.URL, "s3://"):
		entry.Scheme = "s3"
		if *fromFile != "" {
			raw, err := os.ReadFile(*fromFile)
			if err != nil {
				return fmt.Errorf("read --from-file: %w", err)
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				return fmt.Errorf("parse --from-file JSON: %w", err)
			}
			entry.Scheme = "s3"
		} else {
			creds, err := auth.ResolveS3(ctx, rc)
			if err != nil {
				return fmt.Errorf("resolve current s3 credentials to seal: %w", err)
			}
			entry.AccessKeyID = creds.AccessKeyID
			entry.SecretAccessKey = creds.SecretAccessKey
			entry.SessionToken = creds.SessionToken
			entry.EndpointURL = creds.EndpointURL
			entry.Region = creds.Region
		}
	default:
		return fmt.Errorf("unsupported remote URL %q", rc.URL)
	}

	// Build recipient specs.
	// Password-first default for interactive dev machines (zero SSH requirement);
	// automatic random CI master key in non-interactive/CI environments.
	var specs []seal.RecipientSpec
	var generatedKey string
	var cacheSecret string
	usedPassword := false

	explicitSecret := strings.TrimSpace(*passwordFlag)
	if explicitSecret == "" {
		explicitSecret = strings.TrimSpace(*keyFlag)
	}

	if len(sshPubs) == 0 && !*genKey && explicitSecret == "" {
		if seal.IsInteractiveTTY() {
			pw, err := seal.PromptNewPassword()
			if err != nil {
				return err
			}
			explicitSecret = pw
			usedPassword = true
		} else {
			*genKey = true
		}
	}

	for _, pubPath := range sshPubs {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			return fmt.Errorf("read SSH public key %s: %w", pubPath, err)
		}
		specs = append(specs, seal.RecipientSpec{
			SSHPublicKeyLine: strings.TrimSpace(string(raw)),
		})
	}
	if explicitSecret != "" {
		lbl := *label
		if lbl == "" && !seal.IsMasterKey(explicitSecret) {
			lbl = "repo-password"
			usedPassword = true
		}
		specs = append(specs, seal.RecipientSpec{
			MasterKeyOrPassphrase: explicitSecret,
			Label:                 lbl,
		})
		cacheSecret = explicitSecret
	}
	if *genKey {
		mk, err := seal.GenerateMasterKey()
		if err != nil {
			return err
		}
		generatedKey = mk
		lbl := *label
		if lbl == "" {
			lbl = "ci-master-key"
		}
		specs = append(specs, seal.RecipientSpec{
			MasterKeyOrPassphrase: mk,
			Label:                 lbl,
		})
		if cacheSecret == "" {
			cacheSecret = mk
		}
	}

	// Preserve existing remotes if .gvc/credentials.enc already exists and can be unlocked.
	payload := &seal.Payload{Remotes: map[string]seal.RemoteEntry{}}
	var repoID string
	if existingPayload, existingEnv, _, _, err := seal.AutoUnseal(eng.RepoRoot); err == nil {
		payload = existingPayload
		repoID = existingEnv.RepoID
	}
	payload.Remotes[rc.Name] = entry

	env, err := seal.Seal(repoID, payload, specs)
	if err != nil {
		return err
	}
	outPath := seal.EnvelopePath(eng.RepoRoot)
	if err := seal.SaveEnvelope(outPath, env); err != nil {
		return err
	}

	// Cache unlock secret on the current machine so it is unlocked immediately.
	cachedPath := ""
	if cacheSecret != "" {
		if p, err := seal.SaveCachedKey(env.RepoID, cacheSecret); err == nil {
			cachedPath = p
		}
	}

	rel, _ := filepath.Rel(eng.RepoRoot, outPath)
	if rel == "" {
		rel = outPath
	}
	fmt.Printf("Sealed credentials for remote %q (%s) into %s (%d recipient(s))\n", rc.Name, entry.Scheme, rel, len(env.Recipients))
	for _, r := range env.Recipients {
		if r.Fingerprint != "" {
			fmt.Printf("  - %-12s %s (%s)\n", r.Type, r.Label, r.Fingerprint)
		} else {
			fmt.Printf("  - %-12s %s\n", r.Type, r.Label)
		}
	}
	if cachedPath != "" {
		fmt.Printf("Cached unlock key locally at %s\n", cachedPath)
	}
	if generatedKey != "" {
		fmt.Printf("\nCI Master Key (save this once in your CI secrets as GVC_KEY):\n  %s\n\nCommit %s to Git. In CI, set GVC_KEY and run `gvc pull`.\n", generatedKey, rel)
	} else if usedPassword {
		fmt.Printf("\nNext steps:\n  git add .gvc/config %s && git commit -m \"chore: add sealed gvc credentials\"\n  New machine: git clone ... && gvc pull   (prompts once, cached thereafter)\n  CI:          set GVC_PASSWORD and run `gvc pull`\n", rel)
	}
	return nil
}

func cmdAuthGrant(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth grant", flag.ContinueOnError)
	var sshPubs stringListFlag
	fs.Var(&sshPubs, "ssh", "SSH Ed25519 public key file path to authorize (repeatable)")
	genKey := fs.Bool("generate-key", false, "generate and authorize an additional CI master key")
	passwordFlag := fs.String("password", "", "authorize an explicit passphrase")
	keyFlag := fs.String("key", "", "authorize an explicit key or passphrase")
	label := fs.String("label", "", "optional label for the new recipient")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	explicitSecret := strings.TrimSpace(*passwordFlag)
	if explicitSecret == "" {
		explicitSecret = strings.TrimSpace(*keyFlag)
	}
	if len(sshPubs) == 0 && !*genKey && explicitSecret == "" {
		return errors.New("usage: gvc auth grant (--generate-key | --password <pw> | --key <key> | --ssh <pub-file>)")
	}

	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	_, env, dek, _, err := seal.AutoUnsealOrPrompt(eng.RepoRoot)
	if err != nil {
		return err
	}

	var specs []seal.RecipientSpec
	var generatedKey string
	for _, pubPath := range sshPubs {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			return fmt.Errorf("read SSH public key %s: %w", pubPath, err)
		}
		specs = append(specs, seal.RecipientSpec{
			SSHPublicKeyLine: strings.TrimSpace(string(raw)),
			Label:            *label,
		})
	}
	if explicitSecret != "" {
		specs = append(specs, seal.RecipientSpec{
			MasterKeyOrPassphrase: explicitSecret,
			Label:                 *label,
		})
	}
	if *genKey {
		mk, err := seal.GenerateMasterKey()
		if err != nil {
			return err
		}
		generatedKey = mk
		lbl := *label
		if lbl == "" {
			lbl = "ci-master-key"
		}
		specs = append(specs, seal.RecipientSpec{
			MasterKeyOrPassphrase: mk,
			Label:                 lbl,
		})
	}

	if err := seal.AddRecipients(env, dek, specs); err != nil {
		return err
	}
	outPath := seal.EnvelopePath(eng.RepoRoot)
	if err := seal.SaveEnvelope(outPath, env); err != nil {
		return err
	}
	fmt.Printf("Updated %s (%d total recipient(s))\n", seal.DefaultRelPath, len(env.Recipients))
	if generatedKey != "" {
		fmt.Printf("\nNew CI Master Key (GVC_KEY):\n  %s\n", generatedKey)
	}
	return nil
}

func cmdAuthUnlock(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth unlock", flag.ContinueOnError)
	keyFlag := fs.String("key", "", "master key or passphrase (defaults to GVC_KEY / GVC_PASSWORD or prompt)")
	passwordFlag := fs.String("password", "", "repository password (alias for --key)")
	serverFlag := fs.Bool("server", false, "start a temporary local HTTP server to enter the password/key in a browser")
	listenFlag := fs.String("listen", "", "listen address for --server (default 127.0.0.1:0, e.g. 0.0.0.0:8787)")
	timeoutFlag := fs.Duration("timeout", 5*time.Minute, "timeout for --server (0 disables timeout)")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	env, err := seal.LoadEnvelope(seal.EnvelopePath(eng.RepoRoot))
	if err != nil {
		return err
	}

	useServer := *serverFlag || strings.TrimSpace(*listenFlag) != ""
	var secret string
	if useServer {
		if strings.TrimSpace(*keyFlag) != "" || strings.TrimSpace(*passwordFlag) != "" {
			return errors.New("cannot combine --server/--listen with --key or --password")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		secret, err = seal.PromptSecretViaServer(ctx, env, seal.UnlockServerOptions{
			ListenAddr: *listenFlag,
			Timeout:    *timeoutFlag,
			RepoLabel:  filepath.Base(eng.RepoRoot),
			Out:        os.Stdout,
		})
		if err != nil {
			return err
		}
	} else {
		secret = strings.TrimSpace(*keyFlag)
		if secret == "" {
			secret = strings.TrimSpace(*passwordFlag)
		}
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("GVC_KEY"))
		}
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("GVC_PASSWORD"))
		}
		if secret == "" {
			if seal.IsCI() {
				return errors.New("non-interactive CI environment detected: set GVC_PASSWORD or GVC_KEY (or pass --key or --server)")
			}
			pw, err := seal.PromptPassword("Password or key for .gvc/credentials.enc: ")
			if err != nil {
				return err
			}
			secret = strings.TrimSpace(pw)
		}
		if _, _, err := seal.UnsealWithKey(env, secret); err != nil {
			return err
		}
	}
	saved, err := seal.SaveCachedKey(env.RepoID, secret)
	if err != nil {
		return err
	}
	fmt.Printf("Unlocked %s and cached key locally at %s\n", seal.DefaultRelPath, saved)
	return nil
}

func cmdAuthExport(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth export", flag.ContinueOnError)
	rawFlag := fs.Bool("raw", false, "print only the raw key/password")
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	env, err := seal.LoadEnvelope(seal.EnvelopePath(eng.RepoRoot))
	if err != nil {
		return err
	}

	secret := strings.TrimSpace(os.Getenv("GVC_KEY"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("GVC_PASSWORD"))
	}
	if secret == "" {
		if kp, err := seal.CachedKeyPath(env.RepoID); err == nil {
			if raw, err := os.ReadFile(kp); err == nil {
				secret = strings.TrimSpace(string(raw))
			}
		}
	}
	if secret == "" {
		return errors.New("no cached unlock key found for this repository; run `gvc auth unlock` first")
	}
	if _, _, err := seal.UnsealWithKey(env, secret); err != nil {
		return fmt.Errorf("cached key no longer unlocks %s: %w", seal.DefaultRelPath, err)
	}

	if *rawFlag {
		fmt.Println(secret)
		return nil
	}

	quoted := "'" + strings.ReplaceAll(secret, "'", `'\''`) + "'"
	envVar := "GVC_PASSWORD"
	if seal.IsMasterKey(secret) {
		envVar = "GVC_KEY"
	}
	fmt.Printf("Run on a new machine:\n  gvc auth unlock --key %s\n\nOr set in CI:\n  %s=%s\n", quoted, envVar, quoted)
	return nil
}

func cmdAuthRecipients(gf globalFlags) error {
	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	env, err := seal.LoadEnvelope(seal.EnvelopePath(eng.RepoRoot))
	if err != nil {
		return err
	}
	fmt.Printf("%s (repo_id=%s, cipher=%s, %d recipient(s)):\n", seal.DefaultRelPath, env.RepoID, env.Cipher, len(env.Recipients))
	for i, r := range env.Recipients {
		if r.Fingerprint != "" {
			fmt.Printf("  %d. %-12s %-24s %s\n", i+1, r.Type, r.Label, r.Fingerprint)
		} else {
			fmt.Printf("  %d. %-12s %s\n", i+1, r.Type, r.Label)
		}
	}
	return nil
}

func cmdAuthLogin(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
	profile := fs.String("profile", "default", "local credential profile name")
	saFile := fs.String("service-account", "", "Google Service Account JSON file path (gdrive)")
	clientSecretFile := fs.String("client-secret-file", "", "Google Cloud OAuth client_secret.json path (gdrive)")
	clientID := fs.String("client-id", "", "Google OAuth client ID (gdrive)")
	clientSecret := fs.String("client-secret", "", "Google OAuth client secret (gdrive)")
	noBrowser := fs.Bool("no-browser", false, "do not automatically open browser for OAuth")
	accessKey := fs.String("access-key-id", "", "S3 access key ID (s3)")
	secretKey := fs.String("secret-access-key", "", "S3 secret access key (s3)")
	sessionToken := fs.String("session-token", "", "S3 session token (s3, optional)")
	endpoint := fs.String("endpoint-url", "", "custom S3/R2 endpoint URL (s3)")
	region := fs.String("region", "", "S3/R2 region (s3)")
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	scheme := ""
	if fs.NArg() > 0 {
		scheme = strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	}
	// Auto-detect backend from current repo's default remote if omitted
	if scheme == "" {
		if _, cfg, err := openLocalEngine(gf); err == nil {
			if rc, err := cfg.DefaultRemote(gf.remoteName); err == nil {
				switch {
				case strings.HasPrefix(rc.URL, "gdrive://"):
					scheme = "gdrive"
				case strings.HasPrefix(rc.URL, "s3://"):
					scheme = "s3"
				}
			}
		}
	}
	if scheme == "" {
		return errors.New("specify backend: `gvc auth login gdrive` or `gvc auth login s3`")
	}

	switch scheme {
	case "gdrive", "google-drive":
		if *saFile != "" {
			data, err := os.ReadFile(*saFile)
			if err != nil {
				return fmt.Errorf("read service account file: %w", err)
			}
			var check auth.ServiceAccountKey
			if err := json.Unmarshal(data, &check); err != nil || check.ClientEmail == "" || check.PrivateKey == "" {
				return errors.New("invalid Google Service Account JSON (missing client_email or private_key)")
			}
			saved, err := auth.SaveGDriveCredentials(*profile, data)
			if err != nil {
				return err
			}
			fmt.Printf("Saved Google Drive service account (%s) to %s\n", check.ClientEmail, saved)
			return nil
		}

		var oauthCfg *auth.OAuthClientConfig
		if *clientSecretFile != "" {
			raw, err := os.ReadFile(*clientSecretFile)
			if err != nil {
				return fmt.Errorf("read client secret file: %w", err)
			}
			oauthCfg, err = auth.ParseGoogleClientConfig(raw)
			if err != nil {
				return err
			}
		} else {
			cid := strings.TrimSpace(*clientID)
			csec := strings.TrimSpace(*clientSecret)
			if cid == "" {
				cid = strings.TrimSpace(os.Getenv("GVC_GDRIVE_CLIENT_ID"))
			}
			if csec == "" {
				csec = strings.TrimSpace(os.Getenv("GVC_GDRIVE_CLIENT_SECRET"))
			}
			if cid == "" || csec == "" {
				return errors.New("provide --service-account <sa.json>, --client-secret-file <client_secret.json>, or --client-id + --client-secret")
			}
			oauthCfg = &auth.OAuthClientConfig{ClientID: cid, ClientSecret: csec}
		}

		resProxy, err := proxy.Resolve(gf.proxyURL, "", gf.noProxy)
		if err != nil {
			return err
		}
		httpClient := proxy.NewHTTPClient(resProxy)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		creds, err := auth.LoginGDriveLoopback(ctx, oauthCfg, httpClient, func(authURL string) {
			fmt.Printf("Open this URL in your browser to authorize Google Drive:\n\n  %s\n\nWaiting for callback...\n", authURL)
			if !*noBrowser {
				_ = auth.OpenBrowser(authURL)
			}
		})
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(creds, "", "  ")
		if err != nil {
			return err
		}
		saved, err := auth.SaveGDriveCredentials(*profile, append(raw, '\n'))
		if err != nil {
			return err
		}
		fmt.Printf("Saved Google Drive OAuth credentials to %s\n", saved)
		return nil

	case "s3", "r2":
		reader := bufio.NewReader(os.Stdin)
		ak := strings.TrimSpace(*accessKey)
		if ak == "" {
			fmt.Print("S3 Access Key ID: ")
			line, _ := reader.ReadString('\n')
			ak = strings.TrimSpace(line)
		}
		sk := strings.TrimSpace(*secretKey)
		if sk == "" {
			fmt.Print("S3 Secret Access Key: ")
			line, _ := reader.ReadString('\n')
			sk = strings.TrimSpace(line)
		}
		if ak == "" || sk == "" {
			return errors.New("access_key_id and secret_access_key are required")
		}
		saved, err := auth.SaveS3Credentials(*profile, &auth.S3Credentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			SessionToken:    strings.TrimSpace(*sessionToken),
			EndpointURL:     strings.TrimSpace(*endpoint),
			Region:          strings.TrimSpace(*region),
		})
		if err != nil {
			return err
		}
		fmt.Printf("Saved S3 credentials (profile=%s) to %s\n", *profile, saved)
		return nil

	default:
		return fmt.Errorf("unsupported backend %q (supported: gdrive, s3)", scheme)
	}
}

func cmdAuthStatus(gf globalFlags) error {
	ctx := context.Background()
	_, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	rc, err := cfg.DefaultRemote(gf.remoteName)
	if err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(rc.URL, "gdrive://"):
		creds, err := auth.ResolveGDrive(ctx, rc)
		if err != nil {
			return err
		}
		mode := "oauth-refresh"
		if creds.ServiceAccount != nil {
			mode = "service-account (" + creds.ServiceAccount.ClientEmail + ")"
		} else if creds.AccessToken != "" && creds.RefreshToken == "" {
			mode = "access-token"
		}
		fmt.Printf("remote: %s (%s)\nauth:   %s [%s]\n", rc.Name, rc.URL, creds.Source, mode)
		return nil
	case strings.HasPrefix(rc.URL, "s3://"):
		creds, err := auth.ResolveS3(ctx, rc)
		if err != nil {
			return err
		}
		fmt.Printf("remote: %s (%s)\nauth:   %s (region=%s)\n", rc.Name, rc.URL, creds.Source, creds.Region)
		return nil
	default:
		return fmt.Errorf("unsupported remote URL %q", rc.URL)
	}
}

func cmdAuthLogout(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("auth logout", flag.ContinueOnError)
	profile := fs.String("profile", "default", "local credential profile name")
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	scheme := "gdrive"
	if fs.NArg() > 0 {
		scheme = strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	}
	var p string
	var err error
	switch scheme {
	case "gdrive", "google-drive":
		p, err = auth.GDriveCredsPath(*profile)
	case "s3", "r2":
		p, err = auth.S3CredsPath(*profile)
	default:
		return fmt.Errorf("unsupported backend %q (supported: gdrive, s3)", scheme)
	}
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("No saved %s credentials for profile %q\n", scheme, *profile)
			return nil
		}
		return err
	}
	fmt.Printf("Removed %s\n", p)
	return nil
}

func cmdAdd(gf globalFlags, args []string) error {
	targets, err := parseTransferFlags("add", &gf, args)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("usage: gvc add <file-or-dir>...")
	}
	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	for _, target := range targets {
		ptrPath, out, err := eng.Add(target)
		if err != nil {
			return err
		}
		if !gf.quiet {
			rel, _ := filepath.Rel(eng.RepoRoot, ptrPath)
			if rel == "" {
				rel = ptrPath
			}
			fmt.Printf("added %s (%s, %d bytes)\n", rel, out.MD5, out.Size)
		}
	}
	return nil
}

func parseTransferFlags(name string, gf *globalFlags, args []string) ([]string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	addCommonFlags(fs, gf)
	if err := parseArgs(fs, args); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func cmdPush(gf globalFlags, args []string) error {
	targets, err := parseTransferFlags("push", &gf, args)
	if err != nil {
		return err
	}
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if err := attachRemote(ctx, eng, cfg, gf); err != nil {
		return err
	}
	ptrs, err := eng.ResolveTargets(targets)
	if err != nil {
		return err
	}
	pushed, skipped, err := eng.Push(ctx, ptrs)
	if err != nil {
		return err
	}
	if !gf.quiet {
		fmt.Printf("%d object(s) pushed, %d already on remote (%s)\n", pushed, skipped, eng.Remote.URL())
	}
	return nil
}

func cmdPull(gf globalFlags, args []string) error {
	targets, err := parseTransferFlags("pull", &gf, args)
	if err != nil {
		return err
	}
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if err := attachRemote(ctx, eng, cfg, gf); err != nil {
		return err
	}
	ptrs, err := eng.ResolveTargets(targets)
	if err != nil {
		return err
	}
	fetched, checkedOut, err := eng.Pull(ctx, ptrs)
	if err != nil {
		return err
	}
	if !gf.quiet {
		fmt.Printf("%d object(s) fetched, %d file(s) checked out\n", fetched, checkedOut)
	}
	return nil
}

func cmdFetch(gf globalFlags, args []string) error {
	targets, err := parseTransferFlags("fetch", &gf, args)
	if err != nil {
		return err
	}
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if err := attachRemote(ctx, eng, cfg, gf); err != nil {
		return err
	}
	ptrs, err := eng.ResolveTargets(targets)
	if err != nil {
		return err
	}
	fetched, skipped, err := eng.Fetch(ctx, ptrs)
	if err != nil {
		return err
	}
	if !gf.quiet {
		fmt.Printf("%d object(s) fetched, %d already in cache\n", fetched, skipped)
	}
	return nil
}

func cmdCheckout(gf globalFlags, args []string) error {
	targets, err := parseTransferFlags("checkout", &gf, args)
	if err != nil {
		return err
	}
	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	ptrs, err := eng.ResolveTargets(targets)
	if err != nil {
		return err
	}
	n, err := eng.Checkout(ptrs)
	if err != nil {
		return err
	}
	if !gf.quiet {
		fmt.Printf("%d file(s) checked out\n", n)
	}
	return nil
}

func cmdStatus(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cloud := fs.Bool("cloud", false, "compare against remote storage")
	fs.BoolVar(cloud, "c", false, "compare against remote storage")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if *cloud {
		if err := attachRemote(ctx, eng, cfg, gf); err != nil {
			return err
		}
	}
	ptrs, err := eng.ResolveTargets(fs.Args())
	if err != nil {
		return err
	}
	items, err := eng.Status(ctx, ptrs, *cloud)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Println("No .gvc files found.")
		return nil
	}
	for _, it := range items {
		rel, _ := filepath.Rel(eng.RepoRoot, it.Pointer)
		if rel == "" {
			rel = it.Pointer
		}
		if *cloud {
			fmt.Printf("%s\tcache=%v\tremote=%v\t%s", rel, it.InCache, it.InRemote, it.Hash)
			if it.MissingObjs > 0 {
				fmt.Printf("\tmissing=%d", it.MissingObjs)
			}
			if it.MissingRemote > 0 {
				fmt.Printf("\tmissing_remote=%d", it.MissingRemote)
			}
			fmt.Println()
		} else {
			fmt.Printf("%s\tcache=%v\t%s", rel, it.InCache, it.Hash)
			if it.MissingObjs > 0 {
				fmt.Printf("\tmissing=%d", it.MissingObjs)
			}
			fmt.Println()
		}
	}
	return nil
}

func cmdFSCK(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("fsck", flag.ContinueOnError)
	cloud := fs.Bool("cloud", false, "also verify referenced objects exist on the remote")
	fs.BoolVar(cloud, "c", false, "also verify referenced objects exist on the remote")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if *cloud {
		if err := attachRemote(ctx, eng, cfg, gf); err != nil {
			return err
		}
	}
	ptrs, err := eng.ResolveTargets(fs.Args())
	if err != nil {
		return err
	}
	res, err := eng.FSCK(ctx, ptrs, *cloud)
	if err != nil {
		return err
	}
	verdict := "OK"
	if !res.OK() {
		verdict = "FAILED"
	}
	fmt.Printf("%s: %d object(s) checked, %d missing locally, %d corrupt locally, %d missing on remote\n",
		verdict, res.Objects, len(res.MissingLocal), len(res.Corrupt), len(res.MissingRemote))
	for _, h := range res.MissingLocal {
		fmt.Printf("  missing-local   %s\n", h)
	}
	for _, h := range res.Corrupt {
		fmt.Printf("  corrupt-local   %s\n", h)
	}
	for _, h := range res.MissingRemote {
		fmt.Printf("  missing-remote  %s\n", h)
	}
	if !res.OK() {
		return fmt.Errorf("fsck found problems")
	}
	return nil
}

func cmdRemove(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	outs := fs.Bool("outs", false, "also delete the materialized workspace files/directories")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: gvc remove [--outs] <target.gvc>...")
	}
	eng, _, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	ptrs, err := eng.ResolveTargets(fs.Args())
	if err != nil {
		return err
	}
	if len(ptrs) == 0 {
		return fmt.Errorf("no .gvc pointers matched %v", fs.Args())
	}
	res, err := eng.Remove(ptrs, *outs)
	if err != nil {
		return err
	}
	if !gf.quiet {
		if *outs {
			fmt.Printf("removed %d pointer(s) and %d output(s)\n", res.PointersRemoved, res.OutsRemoved)
		} else {
			fmt.Printf("removed %d pointer(s) (workspace outputs kept; pass --outs to delete them)\n", res.PointersRemoved)
		}
	}
	return nil
}

func cmdGC(gf globalFlags, args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	dry := fs.Bool("dry", false, "report unreferenced objects without deleting them")
	fs.BoolVar(dry, "n", false, "report unreferenced objects without deleting them")
	cloud := fs.Bool("cloud", false, "also garbage-collect unreferenced objects on the remote")
	fs.BoolVar(cloud, "c", false, "also garbage-collect unreferenced objects on the remote")
	workspace := fs.Bool("workspace", false, "preserve objects referenced in the current workspace")
	fs.BoolVar(workspace, "w", false, "preserve objects referenced in the current workspace")
	allBranches := fs.Bool("all-branches", false, "preserve objects referenced across all local git branches")
	fs.BoolVar(allBranches, "a", false, "preserve objects referenced across all local git branches")
	allTags := fs.Bool("all-tags", false, "preserve objects referenced across all git tags")
	fs.BoolVar(allTags, "T", false, "preserve objects referenced across all git tags")
	allCommits := fs.Bool("all-commits", false, "preserve objects referenced across all git commits")
	fs.BoolVar(allCommits, "A", false, "preserve objects referenced across all git commits")
	force := fs.Bool("force", false, "required to actually delete remote objects with --cloud")
	fs.BoolVar(force, "f", false, "required to actually delete remote objects with --cloud")
	addCommonFlags(fs, &gf)
	if err := parseArgs(fs, args); err != nil {
		return err
	}

	hasGitScope := *allBranches || *allTags || *allCommits
	hasAnyScope := *workspace || hasGitScope

	if *cloud {
		if !hasAnyScope {
			return errors.New("refusing cloud gc without an explicit scope: pass at least one of --workspace, --all-branches, --all-tags, or --all-commits (tip: preview with --dry first)")
		}
		if fs.NArg() > 0 {
			return errors.New("cannot restrict gc to specific target paths when --cloud is set")
		}
		if !*dry && !*force {
			return errors.New("refusing to delete remote objects without --force (run with --dry to preview first)")
		}
	} else {
		if hasGitScope && fs.NArg() > 0 {
			return errors.New("cannot combine git history flags (--all-branches/--all-tags/--all-commits) with specific target paths")
		}
		if !hasAnyScope {
			*workspace = true
		}
	}

	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	eng.Warn = os.Stderr
	if *cloud {
		if err := attachRemote(ctx, eng, cfg, gf); err != nil {
			return err
		}
	}

	var ptrs []string
	if *workspace {
		ptrs, err = eng.ResolveTargets(fs.Args())
		if err != nil {
			return err
		}
	}

	opts := engine.GCOptions{
		DryRun:        *dry,
		Cloud:         *cloud,
		Workspace:     *workspace,
		AllBranches:   *allBranches,
		AllTags:       *allTags,
		AllCommits:    *allCommits,
		ExplicitScope: fs.NArg() > 0,
	}
	res, err := eng.GCWithOptions(ctx, ptrs, opts)
	if err != nil {
		return err
	}
	verb := "removed"
	if *dry {
		verb = "would remove"
	}
	if !gf.quiet {
		fmt.Printf("gc: %s %d object(s) (%d bytes), %d kept\n", verb, res.Removed, res.FreedBytes, res.Keep)
		if *dry {
			for _, h := range res.RemovedList {
				fmt.Printf("  %s\n", h)
			}
		}
		if *cloud {
			fmt.Printf("gc (cloud): %s %d object(s) (%d bytes), %d kept\n", verb, res.CloudRemoved, res.CloudFreedBytes, res.CloudKeep)
			if *dry {
				for _, h := range res.CloudRemovedList {
					fmt.Printf("  %s\n", h)
				}
			}
		}
	}
	return nil
}

func cmdCheck(gf globalFlags) error {
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if err := attachRemote(ctx, eng, cfg, gf); err != nil {
		return err
	}
	if err := eng.Remote.Check(ctx); err != nil {
		return err
	}
	entries, err := eng.Remote.List(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("OK: %s (auth=%s, %d top-level entries)\n", eng.Remote.URL(), eng.Remote.AuthSource(), len(entries))
	for _, e := range entries {
		fmt.Printf("  %s\n", e)
	}
	return nil
}

func cmdListURL(gf globalFlags, args []string) error {
	ctx := context.Background()
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "remote://") {
		gf.remoteName = strings.TrimPrefix(args[0], "remote://")
	}
	if err := attachRemote(ctx, eng, cfg, gf); err != nil {
		return err
	}
	entries, err := eng.Remote.List(ctx)
	if err != nil {
		return err
	}
	for _, e := range entries {
		fmt.Println(e)
	}
	return nil
}

func cmdRemote(gf globalFlags, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: gvc remote <list|add> ...")
	}
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		for name, rc := range cfg.Remotes {
			mark := " "
			if name == cfg.Core.Remote {
				mark = "*"
			}
			fmt.Printf("%s %s\t%s\n", mark, name, rc.URL)
		}
		return nil
	case "add":
		fs := flag.NewFlagSet("remote add", flag.ContinueOnError)
		def := fs.Bool("d", false, "set as default remote")
		local := fs.Bool("local", false, "write to .gvc/config.local")
		endpoint := fs.String("endpoint-url", "", "custom S3/R2 endpoint URL")
		region := fs.String("region", "", "S3/R2 region")
		credHelper := fs.String("credential-helper", "", "external command outputting credentials JSON to stdout")
		if err := parseArgs(fs, args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 2 {
			return errors.New("usage: gvc remote add [-d] [--local] [--credential-helper <cmd>] <name> <url>")
		}
		rc := &gvc.RemoteConfig{
			Name:             fs.Arg(0),
			URL:              gvc.NormalizeRemoteURL(fs.Arg(1)),
			EndpointURL:      *endpoint,
			Region:           *region,
			CredentialHelper: *credHelper,
		}
		if !supportedRemoteURL(rc.URL) {
			return fmt.Errorf("unsupported remote URL %q (expected gdrive://<folder_id>, s3://<bucket>, or a local directory path)", fs.Arg(1))
		}
		cfgFile := filepath.Join(eng.RepoRoot, ".gvc", "config")
		if *local {
			cfgFile = filepath.Join(eng.RepoRoot, ".gvc", "config.local")
		}
		return gvc.WriteRemoteConfig(cfgFile, *def, rc)
	default:
		return fmt.Errorf("unknown remote subcommand %q", args[0])
	}
}

func cmdDoctor(gf globalFlags) error {
	fmt.Printf("gvc version: %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	eng, cfg, err := openLocalEngine(gf)
	if err != nil {
		fmt.Printf("repo: none (%v)\n", err)
		return nil
	}
	fmt.Printf("repo root: %s\n", eng.RepoRoot)
	fmt.Printf("cache dir: %s\n", eng.Cache.Root)
	fmt.Printf("cache type: %s\n", eng.Cache.TypeString())
	if rc, err := cfg.DefaultRemote(gf.remoteName); err == nil {
		fmt.Printf("default remote: %s -> %s\n", rc.Name, rc.URL)
		if resProxy, err := proxy.Resolve(gf.proxyURL, rc.Proxy, gf.noProxy); err == nil && resProxy != nil {
			fmt.Printf("proxy: %s (%s)\n", resProxy.URL.String(), resProxy.Source)
		} else {
			fmt.Println("proxy: none (direct)")
		}
	} else {
		fmt.Printf("default remote: none (%v)\n", err)
	}
	return nil
}

func printUsage() {
	fmt.Print(`gvc — fast, single-binary, zero-dependency asset version control in Go

Usage:
  gvc [global flags] <command> [args...]

Commands:
  init [options] [remote-url]  Initialize .gvc/ (gdrive://, Drive URL, s3://, or local directory)
                             without a URL on a TTY (or with -i / --provider <gdrive|s3|local|none>)
                             it prompts for the storage provider and remote details
  auth <cmd>                 Manage auth: seal, unlock, export, grant, recipients, login, status, logout
  add <path>...              Hash files/dirs into CAS cache and write .gvc pointers
  remove [--outs] <target>   Untrack .gvc pointers and clean .gitignore (alias: rm)
  push [target.gvc...]       Upload tracked objects to remote (gdrive://, s3://, local)
  pull [target.gvc...]       Fetch objects from remote and checkout to workspace
  fetch [target.gvc...]      Download objects into local cache without checkout
  checkout [target.gvc...]   Materialize cached objects into workspace
  status [--cloud] [target]  Show cache and optional remote sync status
  fsck [--cloud] [target]    Verify cache/remote object integrity (full MD5 check)
  gc [options] [target]      Prune unreferenced cache and optional --cloud remote objects
                             (--dry, --cloud, --workspace, --all-branches, --all-tags,
                              --all-commits, --force). Cloud GC warns and continues when a
                             preserved .dir manifest is missing locally and on the remote.
  check                      Verify remote connectivity and auth (read-only)
  list-url [remote://name]   List top-level entries on the remote
  remote <list|add>          List or configure remotes
  doctor                     Show repo, cache, remote, and proxy diagnostics
  version                    Print version

Flags may appear before or after positional arguments.

Global Flags:
  -r, --remote <name>        Remote name (default: [core] remote)
  --proxy <url>              Explicit proxy URL
  --no-proxy                 Disable proxy auto-detection
  -j <N>                     Concurrent workers (default 4)
  -C <dir>                   Run in directory
  -q                         Quiet output

Environment:
  GVC_CACHE_DIR              Shared CAS cache directory across worktrees
  GVC_CACHE_TYPE             Link strategy (default: reflink,hardlink,copy; set copy to force copies)
  GVC_PROXY                  Explicit proxy URL
`)
}
