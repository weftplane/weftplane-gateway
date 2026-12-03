// Package ssrf implements the SSRF defenses applied to every Gateway dial
// (docs/design-gateway.md §5.6, §7.3):
// blocked-range refusal, wholesale refusal of mixed/blocked resolutions,
// and per-connection IP pinning so DNS rebinding cannot win the
// validate→dial TOCTOU. Resolution happens per connection — no long-lived
// pinned IPs (§6.3).
package ssrf

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrBlocked is returned when resolution yields any blocked address.
// Wholesale: one blocked address refuses the whole resolution (§5.6).
var ErrBlocked = errors.New("ssrf: destination resolves into a blocked range")

// blockedV4/blockedV6 are the §5.6 set: loopback, private,
// link-local incl. cloud metadata, this-network, unique-local, and
// link-local v6.
var blockedV4 = mustParseCIDRs(
	"127.0.0.0/8", // loopback
	"10.0.0.0/8",  // private
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16", // link-local incl. 169.254.169.254 metadata
	"0.0.0.0/8",      // this-network
)

var blockedV6 = mustParseCIDRs(
	"::1/128",   // loopback
	"fc00::/7",  // unique-local
	"fe80::/10", // link-local
)

func mustParseCIDRs(cs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cs))
	for _, c := range cs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("ssrf: bad CIDR " + c)
		}
		out = append(out, n)
	}
	return out
}

// Blocked reports whether ip falls in a blocked range. IPv4-mapped IPv6
// addresses are normalized to their v4 form first — "::ffff:169.254.169.254"
// must not smuggle a metadata dial past the v6 rules.
func Blocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		for _, n := range blockedV4 {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, n := range blockedV6 {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Resolver resolves dial targets to IPs. Injectable for tests (§8.5
// rebinding simulation).
type Resolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

// NetResolver adapts *net.Resolver.
type NetResolver struct{ *net.Resolver }

// LookupIP implements Resolver.
func (r NetResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := r.Resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// Dialer resolves, validates, and pins: every dial goes to the validated
// IP with the original host preserved for TLS SNI / HTTP Host. The
// validated IP is pinned for that connection only (§6.3).
type Dialer struct {
	NDialer *net.Dialer
	DNS     Resolver
	// TLSConfig seeds pinned TLS dials (the http.Transport does not pass
	// its own config when DialTLSContext is set).
	TLSConfig *tls.Config
	// dialFunc is the raw TCP dial target hook (test seam; production
	// leaves it nil and uses NDialer).
	dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDialer builds a validating dialer with conservative defaults
// (5 s connect per §5.2).
func NewDialer() *Dialer {
	return &Dialer{
		NDialer: &net.Dialer{Timeout: 5 * time.Second},
		DNS:     NetResolver{net.DefaultResolver},
	}
}

// Validate resolves host and refuses the dial if any resolved address is
// blocked (wholesale, §5.6). It returns the single validated IP to pin.
// Both bare hosts and host:port forms are accepted.
func (d *Dialer) Validate(ctx context.Context, host string) (net.IP, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.Trim(host, "[]")
	}
	if ip := net.ParseIP(host); ip != nil {
		// Literal address: no resolution, still validated.
		if Blocked(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlocked, ip)
		}
		return ip, nil
	}
	ips, err := d.DNS.LookupIP(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("ssrf: resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("ssrf: resolve %q: no addresses", host)
	}
	for _, ip := range ips {
		if Blocked(ip) {
			return nil, fmt.Errorf("%w: %s for %q", ErrBlocked, ip, host)
		}
	}
	return ips[0], nil
}

// DialContext implements the raw dial (plain http for explicitly
// allowlisted in-cluster upstreams, §5.6).
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ip, err := d.validateAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	if d.dialFunc != nil {
		return d.dialFunc(ctx, network, net.JoinHostPort(ip.String(), portOf(addr)))
	}
	return d.NDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portOf(addr)))
}

// DialTLSContext dials the validated IP and layers TLS with the original
// host as SNI — the pin that defeats DNS rebinding (§5.6). Certificates
// verify against the original host name.
func (d *Dialer) DialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _ := SplitHostPort(addr)
	ip, err := d.validateAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	pinned := net.JoinHostPort(ip.String(), portOf(addr))
	var raw net.Conn
	if d.dialFunc != nil {
		raw, err = d.dialFunc(ctx, network, pinned)
	} else {
		raw, err = d.NDialer.DialContext(ctx, network, pinned)
	}
	if err != nil {
		return nil, err
	}
	return tls.Client(raw, tlsConfigFor(d.TLSConfig, host)), nil
}

// tlsConfigFor seeds the per-host client config: SNI pinned to the
// original host (certificates verify against it), HTTP/2 offered. A nil
// base is valid — it yields a default config with only the pin applied.
func tlsConfigFor(base *tls.Config, host string) *tls.Config {
	var out *tls.Config
	if base != nil {
		out = base.Clone()
	} else {
		out = &tls.Config{}
	}
	out.ServerName = host
	if len(out.NextProtos) == 0 {
		out.NextProtos = []string{"h2", "http/1.1"}
	}
	return out
}

func (d *Dialer) validateAddr(ctx context.Context, addr string) (net.IP, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// Addr without a port: validate the literal/host as-is.
		host = addr
	}
	return d.Validate(ctx, host)
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	if _, err := strconv.Atoi(addr); err == nil {
		return addr // bare port (unusual); pass through
	}
	return ""
}

// SplitHostPort splits "host:port" tolerating bracketed IPv6 literals.
func SplitHostPort(addr string) (host, port string) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]"), ""
	}
	return h, p
}

// Transport builds an *http.Transport whose dials are SSRF-checked and
// pinned. baseTLS seeds the client TLS config (roots, ALPN); per-request
// TLS settings ride the request context. Keep-alive keeps provider
// connections pre-warmed (§3.4) — resolution happens per new connection,
// never per request.
func Transport(baseTLS *tls.Config) *http.Transport {
	return TransportCustom(NewDialer(), baseTLS)
}

// TransportCustom is Transport with an injected dialer (tests, custom
// resolver policies).
func TransportCustom(d *Dialer, baseTLS *tls.Config) *http.Transport {
	d.TLSConfig = baseTLS
	return &http.Transport{
		DialContext:           d.DialContext,
		DialTLSContext:        d.DialTLSContext,
		TLSClientConfig:       baseTLS,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, // time-to-first-byte, §5.2
	}
}
