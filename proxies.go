package auth

import (
	"net/netip"

	"webtyp.com/fmt"
	"webtyp.com/input"
	"webtyp.com/router"
)

// The headers a reverse proxy writes the client's address in (TrustedProxies.Header).
const (
	HeaderXForwardedFor  = "X-Forwarded-For"  // nginx, Caddy, most load balancers: a chain, the client first
	HeaderXRealIP        = "X-Real-IP"        // nginx's single address
	HeaderCFConnectingIP = "CF-Connecting-IP" // Cloudflare in front of a server of yours
)

// TrustedProxies says which reverse proxies in front of the server may tell the client's address. The zero value
// trusts none: the address is the socket's, which a client cannot forge. A header is believed only when the socket
// itself comes from one of CIDRs; with X-Forwarded-For the client is the last address that is not one of them.
//
//	auth.Config{Proxies: auth.TrustedProxies{CIDRs: []string{"173.245.48.0/20"}, Header: auth.HeaderCFConnectingIP}}
type TrustedProxies struct {
	CIDRs  []string // the networks the proxies connect from ("10.0.0.0/8", "2400:cb00::/32")
	Header string   // where they write the client: HeaderXForwardedFor (when empty), HeaderXRealIP, HeaderCFConnectingIP
}

// ErrBadProxies: TrustedProxies has a network that does not parse, or a header that is not one of the three.
const ErrBadProxies domainError = "trusted proxies: bad network or header"

// Validate reports a TrustedProxies that could never work; authority.New refuses to start with it.
func (p TrustedProxies) Validate() error {
	switch p.Header {
	case "", HeaderXForwardedFor, HeaderXRealIP, HeaderCFConnectingIP:
	default:
		return fmt.Err(ErrBadProxies, p.Header)
	}
	for _, c := range p.CIDRs {
		if _, err := netip.ParsePrefix(c); err != nil {
			return fmt.Err(ErrBadProxies, c)
		}
	}
	return nil
}

// trusts reports whether ip is one of the proxies.
func (p TrustedProxies) trusts(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, c := range p.CIDRs {
		if prefix, err := netip.ParsePrefix(c); err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP is the caller's address: the socket's, or what a trusted proxy says (TrustedProxies). Shared by every
// mode that needs an address for the attempt limit, a SecurityEvent or an audit column. The result is canonical
// (input.CanonicalIP): compare it only against addresses stored in that same form.
func ClientIP(ctx router.Context, p TrustedProxies) string {
	return input.CanonicalIP(rawClientIP(ctx, p))
}

// rawClientIP is ClientIP before canonicalisation (one wrapper, so no path skips input.CanonicalIP).
func rawClientIP(ctx router.Context, p TrustedProxies) string {
	socket := HostFromAddr(ctx.Value(router.ContextKeyRemoteAddr))
	if len(p.CIDRs) == 0 || !p.trusts(socket) {
		return socket
	}
	switch p.Header {
	case HeaderXRealIP, HeaderCFConnectingIP:
		if v := fmt.Convert(ctx.GetHeader(p.Header)).TrimSpace().String(); v != "" {
			return v
		}
		return socket
	}
	// X-Forwarded-For: each proxy appends who connected to it, so read from the right and stop at the first address
	// that is not a trusted proxy; everything left of it the client could have written.
	parts := fmt.Split(ctx.GetHeader(HeaderXForwardedFor), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := fmt.Convert(parts[i]).TrimSpace().String()
		if ip != "" && !p.trusts(ip) {
			return ip
		}
	}
	return socket
}
