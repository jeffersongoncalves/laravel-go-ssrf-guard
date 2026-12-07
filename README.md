![Laravel Go SSRF Guard](banners/laravel-go-ssrf-guard.png)

# Laravel Go SSRF Guard

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-ssrf-guard?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ssrf-guard/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-ssrf-guard/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ssrf-guard/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-ssrf-guard?style=flat-square)](LICENSE.md)

Fetch user-supplied URLs safely in [Laravel for Go](https://go.laravel.com):

- only public addresses: private, loopback, link-local, CGNAT, cloud metadata, multicast, documentation and every IPv6 form that wraps an IPv4 address are refused;
- the check runs on the connection being dialed, so a DNS answer that changes between check and connect (DNS rebinding) can't slip through;
- every redirect hop is checked again (scheme and address), up to a limit;
- the response size is capped while reading.

Go port of [jeffersongoncalves/laravel-ssrf-guard](https://github.com/jeffersongoncalves/laravel-ssrf-guard).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-ssrf-guard
```

```go
import ssrfguard "github.com/jeffersongoncalves/laravel-go-ssrf-guard"

laravel.Options{
	Packages: []laravel.Package{ssrfguard.New()},
}
```

## Configuration

| Setting | Env | Default |
|---|---|---|
| `Timeout` | `SSRF_GUARD_TIMEOUT` | `8` seconds |
| `MaxRedirects` | `SSRF_GUARD_MAX_REDIRECTS` | `5` |
| `AllowPrivate` | `SSRF_GUARD_ALLOW_PRIVATE` | `false` (local development only) |
| `MaxResponseSize` | `SSRF_GUARD_MAX_RESPONSE_SIZE` | `10485760` bytes; `0` = no cap |
| `AllowedSchemes` | — | `http`, `https` |

## Usage

```go
guard := ssrfguard.From(r)

res, err := guard.Get(r, userURL) // *Response{Status, Header, Body, URL}
res, err := guard.Do(r, http.MethodPost, webhookURL, strings.NewReader(payload), http.Header{
	"Content-Type": {"application/json"},
})

ok := guard.IsPublicURL(r, userURL) // a quick pre-check, e.g. for validation
ok := ssrfguard.IsPublicIP(netip.MustParseAddr("10.0.0.1")) // false
```

Errors:

- `*BlockedError{URL, Redirect}`: a non-public host or a scheme that isn't allowed, on the first request or a redirect hop;
- `*TooManyRedirectsError`;
- `*ResponseTooLargeError{URL, MaxBytes}`;
- anything `net/http` returns (timeouts, refused connections).

A 303, or a 301/302 after a non-GET/HEAD request, switches to a body-less GET, as browsers do. Proxies from the environment are ignored on purpose: the guard has to see the real address.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
