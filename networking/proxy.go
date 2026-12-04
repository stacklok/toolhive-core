// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/net/http/httpproxy"

	"github.com/stacklok/toolhive-core/env"
)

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
// Only addresses that the proxy configuration itself returned are exempt from
// the dial guard; nothing derived from a request URL is added to that set.
type guardedProxy struct {
	proxyFunc func(*url.URL) (*url.URL, error)
	lookup    func(ctx context.Context, host string) ([]net.IPAddr, error)

	// proxyAddrs holds the host:port of each proxy the config has selected,
	// in the form the transport passes to DialContext.
	proxyAddrs sync.Map
}

func newGuardedProxy(cfg *httpproxy.Config) *guardedProxy {
	return &guardedProxy{
		proxyFunc: cfg.ProxyFunc(),
		lookup:    net.DefaultResolver.LookupIPAddr,
	}
}

// proxy is installed as http.Transport.Proxy.
func (g *guardedProxy) proxy(req *http.Request) (*url.URL, error) {
	proxyURL, err := g.proxyFunc(req.URL)
	if err != nil || proxyURL == nil {
		return proxyURL, err
	}
	if err := g.checkTarget(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	g.proxyAddrs.Store(proxyDialAddr(proxyURL), struct{}{})
	return proxyURL, nil
}

// checkTarget refuses a target that is, or resolves to, a private address.
// It fails closed: a name that does not resolve is refused.
func (g *guardedProxy) checkTarget(ctx context.Context, host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if IsPrivateIP(ip) {
			return fmt.Errorf("refusing to proxy request to %q: %w", host, ErrPrivateIPAddress)
		}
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

// dialContext is installed as http.Transport.DialContext. It dials a selected
// proxy without the private-IP check and guards every other address.
func (g *guardedProxy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if _, ok := g.proxyAddrs.Load(addr); ok {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	return NewPrivateIPBlockingDialContext()(ctx, network, addr)
}

// proxyDialAddr returns the address http.Transport dials for proxyURL: its
// host with the scheme's default port filled in when none is given.
func proxyDialAddr(proxyURL *url.URL) string {
	port := proxyURL.Port()
	if port == "" {
		switch proxyURL.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(proxyURL.Hostname(), port)
}
