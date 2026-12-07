// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/idna"

	"github.com/stacklok/toolhive-core/env"
)

// errProxyAddressRefused is returned, wrapped, when the private-IP guard is on
// and a request that is not proxied would be dialed directly to the address of
// a configured proxy. The proxy is exempt from the dial guard only when it is
// used as a proxy.
var errProxyAddressRefused = errors.New("direct request to a configured proxy address refused")

// errProxyTargetMismatch is returned, wrapped, when the private-IP guard is on
// and a proxied request could name a host to the proxy other than the one the
// pre-flight check judged: a Host override on a plain-HTTP request, or an
// opaque URL.
var errProxyTargetMismatch = errors.New("proxied request names a host other than its URL host")

// proxyConfigFromEnv reads the proxy settings the way httpproxy.FromEnvironment
// does (upper-case name first, then lower-case), but through reader so tests can
// inject them without touching the process environment.
func proxyConfigFromEnv(reader env.Reader) *httpproxy.Config {
	return &httpproxy.Config{
		HTTPProxy:  getEnvAny(reader, "HTTP_PROXY", "http_proxy"),
		HTTPSProxy: getEnvAny(reader, "HTTPS_PROXY", "https_proxy"),
		NoProxy:    getEnvAny(reader, "NO_PROXY", "no_proxy"),
		CGI:        reader.Getenv("REQUEST_METHOD") != "",
	}
}

func getEnvAny(reader env.Reader, names ...string) string {
	for _, name := range names {
		if v := reader.Getenv(name); v != "" {
			return v
		}
	}
	return ""
}

// guardedProxy pairs a proxy selection function with the private-IP guard.
//
// With the guard on, the transport dials the proxy, not the target, so the
// dial-time check would judge the wrong address. guardedProxy instead:
//   - checks the target host of each proxied request before handing it to the
//     proxy (proxy), and
//   - lets the transport dial the operator-configured proxy even when it sits
//     on a private address, while guarding every other dial as before
//     (dialContext).
//
// The proxy addresses are taken from the configuration once, so the dial
// exemption never depends on request order. A request that is dialed
// directly (excluded by NO_PROXY, or a loopback target, which is never
// proxied) but whose dial address is a proxy address is refused: it would
// otherwise reach the proxy as an origin server without the dial guard.
type guardedProxy struct {
	proxyFunc func(*url.URL) (*url.URL, error)
	lookup    func(ctx context.Context, host string) ([]net.IPAddr, error)

	// proxyResolvesTargets skips the local DNS check of a proxied hostname
	// target; IP-literal targets are still checked. See
	// HttpClientBuilder.WithProxyResolvesTargets.
	proxyResolvesTargets bool

	// proxyAddrs holds the host:port of each configured proxy, in the form
	// the transport passes to DialContext. It is read-only after construction.
	proxyAddrs map[string]struct{}
}

func newGuardedProxy(cfg *httpproxy.Config, proxyResolvesTargets bool) *guardedProxy {
	g := &guardedProxy{
		proxyFunc:            cfg.ProxyFunc(),
		lookup:               net.DefaultResolver.LookupIPAddr,
		proxyResolvesTargets: proxyResolvesTargets,
		proxyAddrs:           map[string]struct{}{},
	}
	proxies := []string{cfg.HTTPSProxy}
	if !cfg.CGI {
		// httpproxy ignores HTTP_PROXY in a CGI process.
		proxies = append(proxies, cfg.HTTPProxy)
	}
	for _, p := range proxies {
		u := parseProxyURL(p)
		if u == nil {
			continue
		}
		// A proxy host that cannot be canonicalised is left out, so dialing it
		// stays behind the guard (fail closed).
		if addr, err := dialAddr(u); err == nil {
			g.proxyAddrs[addr] = struct{}{}
		}
	}
	return g
}

// parseProxyURL mirrors parseProxy in golang.org/x/net/http/httpproxy: a value
// with no scheme or host is retried as an http:// URL. It returns nil for an
// empty or unparsable value. httpproxy ignores such a value too, so requests
// that would have used that proxy are dialed directly, behind the guard.
func parseProxyURL(proxy string) *url.URL {
	if proxy == "" {
		return nil
	}
	if u, err := url.Parse(proxy); err == nil && u.Scheme != "" && u.Host != "" {
		return u
	}
	if u, err := url.Parse("http://" + proxy); err == nil && u.Host != "" {
		return u
	}
	return nil
}

// proxy is installed as http.Transport.Proxy.
func (g *guardedProxy) proxy(req *http.Request) (*url.URL, error) {
	proxyURL, err := g.proxyFunc(req.URL)
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		addr, err := dialAddr(req.URL)
		if err != nil {
			return nil, fmt.Errorf("refusing direct request: %w", err)
		}
		if g.isProxyAddr(addr) {
			return nil, fmt.Errorf("refusing direct request to proxy address %q: %w", addr, errProxyAddressRefused)
		}
		return nil, nil
	}
	if err := checkProxiedRequestLine(req); err != nil {
		return nil, err
	}
	if err := g.checkTarget(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	return proxyURL, nil
}

// checkProxiedRequestLine refuses a proxied request whose request line could
// send the proxy to a host other than req.URL's, which is the host checkTarget
// judges. For a plain-HTTP request, http.Transport writes the absolute-form
// request line from req.Host when it is set, so a Host override would
// redirect the proxy. An opaque URL is written as is and is refused outright.
// An https request is tunnelled with CONNECT to req.URL's host, so its Host
// header only reaches the origin, inside the tunnel.
func checkProxiedRequestLine(req *http.Request) error {
	if req.URL.Opaque != "" {
		return fmt.Errorf("refusing to proxy request with an opaque URL: %w", errProxyTargetMismatch)
	}
	if req.Host == "" || req.URL.Scheme != "http" {
		return nil
	}
	want, err := dialAddr(req.URL)
	if err != nil {
		return fmt.Errorf("refusing to proxy request: %w", err)
	}
	got, err := dialAddr(&url.URL{Scheme: req.URL.Scheme, Host: req.Host})
	if err != nil || got != want {
		return fmt.Errorf("refusing to proxy request to %q with Host %q: %w", req.URL.Host, req.Host, errProxyTargetMismatch)
	}
	return nil
}

// isProxyAddr reports whether addr is a configured proxy's address. The host
// is canonicalised first: http.Transport dials an ASCII host with its case
// unchanged, while proxyAddrs holds canonical keys. An address that cannot
// be canonicalised is not a proxy address, so its dial stays guarded.
func (g *guardedProxy) isProxyAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host, err = canonicalHost(host)
	if err != nil {
		return false
	}
	_, ok := g.proxyAddrs[net.JoinHostPort(host, port)]
	return ok
}

// checkTarget refuses a target that is, or resolves to, a private address.
// It fails closed: a name that cannot be canonicalised or does not resolve is
// refused. The name is canonicalised first so the check sees the same ASCII
// name the transport sends to the proxy. With proxyResolvesTargets set, a
// hostname is not resolved here; only IP literals are checked.
func (g *guardedProxy) checkTarget(ctx context.Context, rawHost string) error {
	host, err := canonicalHost(rawHost)
	if err != nil {
		return fmt.Errorf("refusing to proxy request to %q: %w", rawHost, err)
	}
	if ip := parseIPLiteral(host); ip != nil {
		if IsPrivateIP(ip) {
			return fmt.Errorf("refusing to proxy request to %q: %w", host, ErrPrivateIPAddress)
		}
		return nil
	}
	if g.proxyResolvesTargets {
		return nil
	}
	addrs, err := g.lookup(ctx, host)
	if err != nil {
		return fmt.Errorf("refusing to proxy request to %q: could not resolve host: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("refusing to proxy request to %q: host resolved to no addresses", host)
	}
	for _, a := range addrs {
		if IsPrivateIP(a.IP) {
			return fmt.Errorf("refusing to proxy request to %q: %w", host, ErrPrivateIPAddress)
		}
	}
	return nil
}

// parseIPLiteral parses host as an IP address, ignoring an IPv6 zone
// ("fe80::1%eth0"), which net.ParseIP rejects. Without this, a zoned literal
// would be treated as a hostname, and skip the IP check when the proxy
// resolves targets. It returns nil when host is not an IP literal.
func parseIPLiteral(host string) net.IP {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

// dialContext is installed as http.Transport.DialContext. It dials a selected
// proxy without the private-IP check and guards every other address.
func (g *guardedProxy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if g.isProxyAddr(addr) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return NewPrivateIPBlockingDialContext()(ctx, network, addr)
}

// dialAddr returns the address http.Transport dials for u: its canonical host
// (see canonicalHost) with the scheme's default port filled in when none is
// given.
func dialAddr(u *url.URL) (string, error) {
	host, err := canonicalHost(u.Hostname())
	if err != nil {
		return "", err
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), nil
}

// canonicalHost returns host in the form used to compare and resolve it:
// lower-cased, with a non-ASCII name converted by idna.Lookup.ToASCII as
// http.Transport and httpproxy do. Without this, a full-width or Unicode
// spelling of a proxy host would not match its configured address, although
// the transport dials the same ASCII name.
func canonicalHost(host string) (string, error) {
	if isASCII(host) {
		return strings.ToLower(host), nil
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("invalid host name %q: %w", host, err)
	}
	return strings.ToLower(ascii), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
