package ssrfguard_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	sg "github.com/jeffersongoncalves/laravel-go-ssrf-guard"
)

func TestClassifiesAddresses(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !sg.IsPublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be public", ip)
		}
	}
	for _, ip := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "198.18.0.1", "224.0.0.1", "255.255.255.255", "192.0.2.1",
		"::1", "::", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::808:808",
		"2001::1", "2002::1", "2001:db8::1", "::7f00:1", "2600::5efe:a00:1",
	} {
		if sg.IsPublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("%s should be blocked", ip)
		}
	}
}

func TestBlocksNonPublicAndBadSchemes(t *testing.T) {
	ctx := context.Background()
	guard := sg.New()
	for _, u := range []string{"http://127.0.0.1/", "http://[::1]:8080/", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd", "gopher://8.8.8.8/", "not a url"} {
		if guard.IsPublicURL(ctx, u) {
			t.Errorf("%s should be blocked", u)
		}
	}
	if !guard.IsPublicURL(ctx, "https://8.8.8.8/") {
		t.Error("8.8.8.8 should be public")
	}

	var blocked *sg.BlockedError
	if _, err := guard.Get(ctx, "http://localhost:1/"); !errors.As(err, &blocked) || blocked.Redirect {
		t.Errorf("localhost = %v", err)
	}
	if !sg.New(func(cfg *sg.Config) { cfg.AllowPrivate = true }).IsPublicURL(ctx, "http://127.0.0.1/") {
		t.Error("AllowPrivate should allow loopback")
	}
}

func TestFollowsRedirectsAndCapsSize(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hop":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer server.Close()
	ctx := context.Background()
	dev := sg.New(func(cfg *sg.Config) { cfg.AllowPrivate, cfg.MaxResponseSize = true, 50 })

	res, err := dev.Get(ctx, server.URL+"/hop")
	if err != nil || string(res.Body) != "ok" || !strings.HasSuffix(res.URL, "/ok") {
		t.Errorf("hop = %+v, %v", res, err)
	}
	var tooMany *sg.TooManyRedirectsError
	if _, err := dev.Get(ctx, server.URL+"/loop"); !errors.As(err, &tooMany) {
		t.Errorf("loop = %v", err)
	}
	var blocked *sg.BlockedError
	if _, err := dev.Get(ctx, server.URL+"/file"); !errors.As(err, &blocked) || !blocked.Redirect {
		t.Errorf("file redirect = %v", err)
	}
	var tooLarge *sg.ResponseTooLargeError
	if _, err := dev.Get(ctx, server.URL+"/big"); !errors.As(err, &tooLarge) {
		t.Errorf("big = %v", err)
	}
	if _, err := sg.New().Get(ctx, server.URL+"/ok"); !errors.As(err, &blocked) {
		t.Errorf("loopback server = %v", err)
	}
}
