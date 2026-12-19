package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Resolved describes the proxy chosen for outbound HTTP requests.
type Resolved struct {
	URL    *url.URL
	Source string
}

// Resolve determines the proxy URL in priority order:
// 1. explicitFlag (--proxy)
// 2. configProxy (remote proxy setting)
// 3. GVC_PROXY / DVC_PROXY
// 4. HTTPS_PROXY / https_proxy / HTTP_PROXY / http_proxy
// 5. macOS system proxy via `scutil --proxy` (when on darwin)
// If noProxy is true, returns nil without error.
func Resolve(explicitFlag, configProxy string, noProxy bool) (*Resolved, error) {
	if noProxy {
		return nil, nil
	}
	candidates := []struct {
		val    string
		source string
	}{
		{explicitFlag, "--proxy"},
		{configProxy, "remote.proxy"},
		{os.Getenv("GVC_PROXY"), "GVC_PROXY"},
		{os.Getenv("DVC_PROXY"), "DVC_PROXY"},
		{os.Getenv("HTTPS_PROXY"), "HTTPS_PROXY"},
		{os.Getenv("https_proxy"), "https_proxy"},
		{os.Getenv("HTTP_PROXY"), "HTTP_PROXY"},
		{os.Getenv("http_proxy"), "http_proxy"},
	}
	for _, c := range candidates {
		raw := strings.TrimSpace(c.val)
		if raw == "" {
			continue
		}
		u, err := normalizeProxyURL(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy %q from %s: %w", raw, c.source, err)
		}
		return &Resolved{URL: u, Source: c.source}, nil
	}
	if runtime.GOOS == "darwin" {
		if u := detectMacOSSystemProxy(); u != nil {
			return &Resolved{URL: u, Source: "macOS system proxy"}, nil
		}
	}
	return nil, nil
}

// Probe checks TCP reachability of the proxy within timeout.
func (r *Resolved) Probe(timeout time.Duration) error {
	if r == nil || r.URL == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	hostPort := r.URL.Host
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		port := "80"
		if r.URL.Scheme == "https" {
			port = "443"
		} else if strings.HasPrefix(r.URL.Scheme, "socks") {
			port = "1080"
		}
		hostPort = net.JoinHostPort(r.URL.Hostname(), port)
	}
	conn, err := net.DialTimeout("tcp", hostPort, timeout)
	if err != nil {
		return fmt.Errorf("proxy %s (%s) unreachable: %w (pass --no-proxy if direct network works)", r.URL.String(), r.Source, err)
	}
	_ = conn.Close()
	return nil
}

// NewHTTPClient returns an *http.Client configured with the resolved proxy and
// sensible transport timeouts for large asset transfers.
func NewHTTPClient(res *Resolved) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   20 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	if res != nil && res.URL != nil {
		tr.Proxy = http.ProxyURL(res.URL)
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: tr,
	}
}

func normalizeProxyURL(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing host")
	}
	return u, nil
}

// ParseScutilProxy parses `scutil --proxy` output on macOS.
func ParseScutilProxy(text string) *url.URL {
	kv := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		kv[k] = v
	}
	pick := func(prefix, scheme, defaultPort string) *url.URL {
		if kv[prefix+"Enable"] != "1" {
			return nil
		}
		host := kv[prefix+"Proxy"]
		if host == "" {
			return nil
		}
		port := kv[prefix+"Port"]
		if port == "" {
			port = defaultPort
		}
		u, err := normalizeProxyURL(fmt.Sprintf("%s://%s:%s", scheme, host, port))
		if err != nil {
			return nil
		}
		return u
	}
	if u := pick("HTTPS", "http", "80"); u != nil {
		return u
	}
	if u := pick("HTTP", "http", "80"); u != nil {
		return u
	}
	return pick("SOCKS", "socks5", "1080")
}

func detectMacOSSystemProxy() *url.URL {
	out, err := exec.Command("scutil", "--proxy").Output()
	if err != nil {
		return nil
	}
	return ParseScutilProxy(string(out))
}
