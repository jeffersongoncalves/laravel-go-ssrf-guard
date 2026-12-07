// Package ssrfguard fetches user-supplied URLs for Laravel for Go only when the address being
// dialed is public. The check runs on the connection itself (no DNS-rebinding window), again
// on each redirect hop, and the response size is capped while reading.
package ssrfguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	laravel "go.laravel.com"
)

// Config holds the guard settings.
type Config struct {
	Timeout         time.Duration // SSRF_GUARD_TIMEOUT (seconds, whole request), default 8
	MaxRedirects    int           // SSRF_GUARD_MAX_REDIRECTS, default 5
	AllowedSchemes  []string      // default http, https
	AllowPrivate    bool          // SSRF_GUARD_ALLOW_PRIVATE (local development only), default false
	MaxResponseSize int64         // SSRF_GUARD_MAX_RESPONSE_SIZE (bytes, 0 = no cap), default 10 MiB
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{Timeout: 8 * time.Second, MaxRedirects: 5, AllowedSchemes: []string{"http", "https"}, MaxResponseSize: 10 << 20}
}

// BlockedError is a request (Redirect false) or a redirect hop (Redirect true) to a
// non-public host or a scheme that isn't allowed.
type BlockedError struct {
	URL      string
	Redirect bool
}

func (e *BlockedError) Error() string {
	if e.Redirect {
		return "SSRF guard blocked a redirect to a non-public host: " + e.URL
	}
	return "SSRF guard blocked a request to a non-public host: " + e.URL
}

// TooManyRedirectsError is a request that exceeded MaxRedirects.
type TooManyRedirectsError struct{ URL string }

func (e *TooManyRedirectsError) Error() string {
	return "SSRF guard aborted a request that exceeded the redirect limit: " + e.URL
}

// ResponseTooLargeError is a body over MaxResponseSize.
type ResponseTooLargeError struct {
	URL      string
	MaxBytes int64
}

func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("SSRF guard aborted a response exceeding %d bytes: %s", e.MaxBytes, e.URL)
}

var errNonPublic = errors.New("non-public address")

// Response is a fully read response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	URL    string // the URL that produced it, after redirects
}

// Guard is the SSRF guard.
type Guard struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Guard {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Guard{configure: configure, config: cfg}
}

// WithConfig returns a guard with cfg as is.
func WithConfig(cfg Config) *Guard { return &Guard{config: cfg} }

// Register reads SSRF_GUARD_*.
func (g *Guard) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Timeout = time.Duration(env.Int("SSRF_GUARD_TIMEOUT", 8)) * time.Second
	cfg.MaxRedirects = env.Int("SSRF_GUARD_MAX_REDIRECTS", cfg.MaxRedirects)
	cfg.AllowPrivate = env.Bool("SSRF_GUARD_ALLOW_PRIVATE", false)
	cfg.MaxResponseSize = int64(env.Int("SSRF_GUARD_MAX_RESPONSE_SIZE", int(cfg.MaxResponseSize)))
	for _, c := range g.configure {
		c(&cfg)
	}
	g.config = cfg
	app.Services(g)
	return nil
}

// From resolves the registered guard.
func From(ctx context.Context) *Guard { return laravel.ServicesOf[*Guard](ctx) }

func (g *Guard) allowedScheme(u *url.URL) bool {
	return slices.Contains(g.config.AllowedSchemes, strings.ToLower(u.Scheme)) && u.Hostname() != ""
}

// IsPublicURL reports whether rawURL has an allowed scheme and resolves only to public
// addresses. Requests check again when dialing.
func (g *Guard) IsPublicURL(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || !g.allowedScheme(u) {
		return false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return g.config.AllowPrivate || IsPublicIP(ip)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(addrs) == 0 {
		return false
	}
	return g.config.AllowPrivate || !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !IsPublicIP(a) })
}

// Get sends a GET request.
func (g *Guard) Get(ctx context.Context, rawURL string) (*Response, error) {
	return g.Do(ctx, http.MethodGet, rawURL, nil, nil)
}

// Do sends a request, following up to MaxRedirects redirects. Every connection is checked
// when dialed, so a redirect or a DNS answer that changes in between can't reach a private
// address. 303 (and 301/302 for non-GET/HEAD) switch to a body-less GET, as browsers do.
func (g *Guard) Do(ctx context.Context, method, rawURL string, body io.Reader, header http.Header) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !g.allowedScheme(u) {
		return nil, &BlockedError{URL: rawURL}
	}
	redirected := false
	dialer := &net.Dialer{Timeout: g.config.Timeout, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		ip, err := netip.ParseAddr(host)
		if err != nil || (!g.config.AllowPrivate && !IsPublicIP(ip)) {
			return errNonPublic
		}
		return nil
	}}
	client := &http.Client{
		Timeout:   g.config.Timeout,
		Transport: &http.Transport{Proxy: nil, DialContext: dialer.DialContext, ForceAttemptHTTP2: true},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirected = true
			if len(via) > g.config.MaxRedirects {
				return &TooManyRedirectsError{URL: rawURL}
			}
			if !g.allowedScheme(req.URL) {
				return &BlockedError{URL: req.URL.String(), Redirect: true}
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := client.Do(req)
	if err != nil {
		var blocked *BlockedError
		var tooMany *TooManyRedirectsError
		switch {
		case errors.As(err, &blocked):
			return nil, blocked
		case errors.As(err, &tooMany):
			return nil, tooMany
		case errors.Is(err, errNonPublic):
			current := rawURL
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				current = urlErr.URL
			}
			return nil, &BlockedError{URL: current, Redirect: redirected}
		}
		return nil, err
	}
	defer res.Body.Close()
	return g.read(res)
}

func (g *Guard) read(res *http.Response) (*Response, error) {
	final := res.Request.URL.String()
	limit := g.config.MaxResponseSize
	reader := io.Reader(res.Body)
	if limit > 0 {
		if res.ContentLength > limit {
			return nil, &ResponseTooLargeError{URL: final, MaxBytes: limit}
		}
		reader = io.LimitReader(res.Body, limit+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(body)) > limit {
		return nil, &ResponseTooLargeError{URL: final, MaxBytes: limit}
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: body, URL: final}, nil
}

var deniedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "64:ff9b::/96", "64:ff9b:1::/48",
		"2001::/32", "2001:db8::/32", "2002::/16",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// IsPublicIP reports public unicast only: private, loopback, link-local, CGNAT, benchmarking,
// reserved, multicast, documentation and every IPv6 form that wraps an IPv4 address are refused.
func IsPublicIP(ip netip.Addr) bool {
	ip = ip.WithZone("")
	if ip.Is4In6() {
		return false
	}
	if ip.Is6() {
		b := ip.As16()
		// IPv4-compatible (::a.b.c.d) and ISATAP (…:0:5efe:a.b.c.d / …:200:5efe:…).
		if [12]byte(b[:12]) == [12]byte{} || (b[8]&0xfd == 0 && b[9] == 0 && b[10] == 0x5e && b[11] == 0xfe) {
			return false
		}
	}
	return !slices.ContainsFunc(deniedPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}
