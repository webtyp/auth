package tests

import (
	"testing"

	"webtyp.com/auth"
	"webtyp.com/router"
	"webtyp.com/router/backend/mock"
)

// HostFromAddr must strip the port from a net/http-style "host:port" address
// without mangling an IPv6 literal's brackets. See ClientIP's doc comment for
// why this exists: naive fmt.Split(addr, ":") returned "[" for any IPv6
// address, a real bug previously leaf-patched in veltylabs/staff_manager
// instead of fixed here.
func TestHostFromAddr(t *testing.T) {
	cases := []struct{ addr, want string }{
		{"127.0.0.1:54321", "127.0.0.1"},
		{"[::1]:54321", "::1"},
		{"[2001:db8::1]:8080", "2001:db8::1"},
		{"", ""},
	}
	for _, c := range cases {
		if got := auth.HostFromAddr(c.addr); got != c.want {
			t.Errorf("HostFromAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

// ClientIP is the one place an IP enters auth, so it returns the canonical
// spelling (input.CanonicalIP): one "localhost" reaches the server as ::1 from
// curl and as 127.0.0.1 from Chrome, and a trusted device stored under one
// spelling rejected the other — DEV_AUTOLOGIN and the real login alike
// (EventIPMismatch with the right RUT, mjosefa-cms 2026-09-26).
func TestClientIP_Canonical(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{"ipv6 loopback", "[::1]:54321", "127.0.0.1"},
		{"ipv4 loopback", "127.0.0.1:54321", "127.0.0.1"},
		{"ipv4-mapped peer", "[::ffff:192.168.1.5]:54321", "192.168.1.5"},
		{"lan ipv4 unchanged", "192.168.1.5:54321", "192.168.1.5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := &mock.Context{}
			ctx.SetValue(router.ContextKeyRemoteAddr, c.remoteAddr)
			if got := auth.ClientIP(ctx, auth.TrustedProxies{}); got != c.want {
				t.Errorf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

// A client writes X-Forwarded-For itself: before, the first value was believed, so naming a staff computer's IP
// was enough for trusted_ip, and changing it skipped the attempt limit (SECURITY A1). Only a proxy listed in
// TrustedProxies is believed, and from X-Forwarded-For only the address that proxy appended.
func TestClientIP_TrustsOnlyListedProxies(t *testing.T) {
	behindProxy := auth.TrustedProxies{CIDRs: []string{"10.0.0.0/8"}}
	cloudflare := auth.TrustedProxies{CIDRs: []string{"173.245.48.0/20"}, Header: auth.HeaderCFConnectingIP}
	cases := []struct {
		name       string
		proxies    auth.TrustedProxies
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{"no proxies: header ignored", auth.TrustedProxies{}, "203.0.113.9:4000",
			map[string]string{auth.HeaderXForwardedFor: "192.168.1.50"}, "203.0.113.9"},
		{"sender is not a listed proxy: header ignored", behindProxy, "203.0.113.9:4000",
			map[string]string{auth.HeaderXForwardedFor: "192.168.1.50"}, "203.0.113.9"},
		{"listed proxy: the address it appended", behindProxy, "10.0.0.2:80",
			map[string]string{auth.HeaderXForwardedFor: "198.51.100.7"}, "198.51.100.7"},
		{"client-written prefix is skipped", behindProxy, "10.0.0.2:80",
			map[string]string{auth.HeaderXForwardedFor: "192.168.1.50, 198.51.100.7"}, "198.51.100.7"},
		{"chain of listed proxies", behindProxy, "10.0.0.2:80",
			map[string]string{auth.HeaderXForwardedFor: "192.168.1.50, 198.51.100.7, 10.0.0.9"}, "198.51.100.7"},
		{"listed proxy without header: the socket", behindProxy, "10.0.0.2:80", nil, "10.0.0.2"},
		{"cloudflare header from cloudflare", cloudflare, "173.245.48.10:443",
			map[string]string{auth.HeaderCFConnectingIP: "198.51.100.7", auth.HeaderXForwardedFor: "192.168.1.50"}, "198.51.100.7"},
		{"cloudflare header from anyone else", cloudflare, "203.0.113.9:443",
			map[string]string{auth.HeaderCFConnectingIP: "192.168.1.50"}, "203.0.113.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := &mock.Context{}
			ctx.SetValue(router.ContextKeyRemoteAddr, c.remoteAddr)
			for k, v := range c.headers {
				ctx.SetHeader(k, v)
			}
			if got := auth.ClientIP(ctx, c.proxies); got != c.want {
				t.Errorf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

// authority refuses to start with proxies that could never match: a typo would silently trust nobody, or a header
// no proxy writes.
func TestClientIP_BadProxiesRefused(t *testing.T) {
	for _, p := range []auth.TrustedProxies{
		{CIDRs: []string{"10.0.0.0/33"}},
		{CIDRs: []string{"not-a-network"}},
		{CIDRs: []string{"10.0.0.0/8"}, Header: "X-Client"},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want an error", p)
		}
	}
	if err := (auth.TrustedProxies{CIDRs: []string{"10.0.0.0/8", "2400:cb00::/32"}, Header: auth.HeaderXRealIP}).Validate(); err != nil {
		t.Errorf("valid proxies refused: %v", err)
	}
}
