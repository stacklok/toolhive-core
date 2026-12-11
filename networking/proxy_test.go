// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http/httpproxy"

	"github.com/stacklok/toolhive-core/env"
)

// mapEnv is an env.Reader backed by a map, so proxy tests never touch the
// process environment.
type mapEnv map[string]string

func (m mapEnv) Getenv(key string) string { return m[key] }

func (m mapEnv) LookupEnv(key string) (string, bool) {
	v, ok := m[key]
	return v, ok
}

// Environment variable names read by proxyConfigFromEnv.
const (
	envHTTPProxy       = "HTTP_PROXY"
	envHTTPProxyLower  = "http_proxy"
	envHTTPSProxy      = "HTTPS_PROXY"
	envHTTPSProxyLower = "https_proxy"
	envNoProxy         = "NO_PROXY"
	envNoProxyLower    = "no_proxy"
	envRequestMethod   = "REQUEST_METHOD"
)

// Test values. testPublicIP is a public address used only as a request
// target: requests to it go to a test proxy, which answers without
// forwarding, so it is never actually contacted.
const (
	testPublicIP         = "93.184.215.14"
	testPrivateIP        = "10.1.2.3"
	testOtherPrivateIP   = "10.0.0.1"
	testPrivateTargetURL = "http://10.1.2.3/jwks.json"
	testIdPHost          = "idp.example"
	testNoProxyHost      = "internal.example"
	testPunycodeHost     = "xn--bcher-kva.example"
	testInvalidIDNHost   = "-ü-.example"
	testProxyAddr        = "proxy.example:3128"
	testHTTPProxyURL     = "http://h.example:3128"
	testHTTPSProxyURL    = "http://s.example:3128"
	testTLSProxyURL      = "https://proxy.example"
	testPrivateProxyURL  = "http://10.0.0.5:3128"
	testMetadataIP       = "169.254.169.254"
	testEgressProxyURL   = "http://proxy.example:3128"
	testTunnelTarget     = "example.com:443"

	errMatchRefusingToProxy = "refusing to proxy"
)

func TestProxyConfigFromEnv(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		env  mapEnv
		want httpproxy.Config
	}{
		{
			name: "nothing set",
			env:  mapEnv{},
			want: httpproxy.Config{},
		},
		{
			name: "upper-case names",
			env: mapEnv{
				envHTTPProxy:  testHTTPProxyURL,
				envHTTPSProxy: testHTTPSProxyURL,
				envNoProxy:    testNoProxyHost,
			},
			want: httpproxy.Config{
				HTTPProxy:  testHTTPProxyURL,
				HTTPSProxy: testHTTPSProxyURL,
				NoProxy:    testNoProxyHost,
			},
		},
		{
			name: "lower-case names",
			env: mapEnv{
				envHTTPProxyLower:  testHTTPProxyURL,
				envHTTPSProxyLower: testHTTPSProxyURL,
				envNoProxyLower:    testNoProxyHost,
			},
			want: httpproxy.Config{
				HTTPProxy:  testHTTPProxyURL,
				HTTPSProxy: testHTTPSProxyURL,
				NoProxy:    testNoProxyHost,
			},
		},
		{
			name: "upper-case wins over lower-case",
			env: mapEnv{
				envHTTPSProxy:      "http://upper.example:3128",
				envHTTPSProxyLower: "http://lower.example:3128",
			},
			want: httpproxy.Config{HTTPSProxy: "http://upper.example:3128"},
		},
		{
			name: "CGI request disables HTTP_PROXY",
			env:  mapEnv{envRequestMethod: "GET"},
			want: httpproxy.Config{CGI: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, *proxyConfigFromEnv(tt.env))
		})
	}
}

func mustDialAddr(t *testing.T, u *url.URL) string {
	t.Helper()
	addr, err := dialAddr(u)
	require.NoError(t, err)
	return addr
}

func TestDialAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		proxy   string
		want    string
		wantErr bool
	}{
		{proxy: "http://proxy.example", want: "proxy.example:80"},
		{proxy: testTLSProxyURL, want: "proxy.example:443"},
		{proxy: "socks5://proxy.example", want: "proxy.example:1080"},
		{proxy: "socks5h://proxy.example", want: "proxy.example:1080"},
		{proxy: testEgressProxyURL, want: testProxyAddr},
		{proxy: testPrivateProxyURL, want: "10.0.0.5:3128"},
		{proxy: "http://[fd00::1]:3128", want: "[fd00::1]:3128"},
		{proxy: "http://Proxy.Example:3128", want: testProxyAddr},
		{proxy: "https://ｌｏｃａｌｈｏｓｔ:3129", want: "localhost:3129"},
		{proxy: "http://Bücher.example", want: "xn--bcher-kva.example:80"},
		{proxy: "http://" + testInvalidIDNHost, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.proxy, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.proxy)
			require.NoError(t, err)
			if tt.wantErr {
				_, err := dialAddr(u)
				assert.Error(t, err)
				return
			}
			assert.Equal(t, tt.want, mustDialAddr(t, u))
		})
	}
}

func TestCanonicalHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		host    string
		want    string
		wantErr bool
	}{
		{host: testIdPHost, want: testIdPHost},
		{host: "IdP.Example", want: "idp.example"},
		{host: testOtherPrivateIP, want: testOtherPrivateIP},
		{host: "ｌｏｃａｌｈｏｓｔ", want: "localhost"},
		{host: "Bücher.example", want: testPunycodeHost},
		{host: "１０.０.０.１", want: testOtherPrivateIP},
		{host: testInvalidIDNHost, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			t.Parallel()
			got, err := canonicalHost(tt.host)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGuardedProxy_CheckTarget(t *testing.T) {
	t.Parallel()

	resolveTo := func(ips ...string) func(context.Context, string) ([]net.IPAddr, error) {
		return func(context.Context, string) ([]net.IPAddr, error) {
			addrs := make([]net.IPAddr, 0, len(ips))
			for _, ip := range ips {
				addrs = append(addrs, net.IPAddr{IP: net.ParseIP(ip)})
			}
			return addrs, nil
		}
	}
	errLookup := errors.New("no such host")

	tests := []struct {
		name          string
		host          string
		proxyResolves bool
		lookup        func(context.Context, string) ([]net.IPAddr, error)
		wantErr       bool
		wantPrivIP    bool
	}{
		{name: "public IPv4 literal", host: testPublicIP},
		{name: "public IPv6 literal", host: "2606:4700::1"},
		{name: "private IPv4 literal", host: testPrivateIP, wantErr: true, wantPrivIP: true},
		{name: "loopback literal", host: "127.0.0.1", wantErr: true, wantPrivIP: true},
		{name: "link-local metadata literal", host: testMetadataIP, wantErr: true, wantPrivIP: true},
		{name: "private IPv6 literal", host: "fd00::1", wantErr: true, wantPrivIP: true},
		{name: "hostname resolving to public", host: testIdPHost, lookup: resolveTo(testPublicIP)},
		{
			name: "hostname resolving to private", host: testIdPHost,
			lookup: resolveTo(testOtherPrivateIP), wantErr: true, wantPrivIP: true,
		},
		{
			name: "hostname with any private address", host: testIdPHost,
			lookup: resolveTo(testPublicIP, "192.168.1.1"), wantErr: true, wantPrivIP: true,
		},
		{
			name: "lookup failure fails closed", host: testIdPHost,
			lookup:  func(context.Context, string) ([]net.IPAddr, error) { return nil, errLookup },
			wantErr: true,
		},
		{name: "no addresses fails closed", host: testIdPHost, lookup: resolveTo(), wantErr: true},
		{
			name: "Unicode hostname is resolved in its ASCII form", host: "Bücher.example",
			lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host != testPunycodeHost {
					return nil, fmt.Errorf("resolved %q, want the punycode name", host)
				}
				return []net.IPAddr{{IP: net.ParseIP(testPublicIP)}}, nil
			},
		},
		{name: "full-width IP literal is checked as an IP", host: "１０.０.０.１", wantErr: true, wantPrivIP: true},
		{name: "invalid IDN fails closed", host: testInvalidIDNHost, wantErr: true},
		{name: "proxy resolves targets: hostname is not resolved", host: testIdPHost, proxyResolves: true},
		{
			name: "proxy resolves targets: private IP literal still refused", host: testPrivateIP,
			proxyResolves: true, wantErr: true, wantPrivIP: true,
		},
		{name: "zoned link-local literal", host: "fe80::1%eth0", wantErr: true, wantPrivIP: true},
		{
			name: "proxy resolves targets: zoned link-local literal still refused", host: "fe80::1%eth0",
			proxyResolves: true, wantErr: true, wantPrivIP: true,
		},
		{
			name: "proxy resolves targets: zoned IPv4-mapped metadata literal still refused",
			host: "::ffff:169.254.169.254%eth0", proxyResolves: true, wantErr: true, wantPrivIP: true,
		},
		{name: "proxy resolves targets: zoned public literal is allowed", host: "2606:4700::1%eth0", proxyResolves: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(&httpproxy.Config{}, tt.proxyResolves)
			g.lookup = tt.lookup
			if g.lookup == nil {
				g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
					t.Fatal("this target must not be resolved")
					return nil, nil
				}
			}

			err := g.checkTarget(t.Context(), tt.host)
			if !tt.wantErr {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.wantPrivIP, errors.Is(err, ErrPrivateIPAddress))
		})
	}
}

func TestGuardedProxy_Proxy(t *testing.T) {
	t.Parallel()

	cfg := &httpproxy.Config{
		HTTPProxy:  testPrivateProxyURL,
		HTTPSProxy: testTLSProxyURL,
		NoProxy:    "direct.example,10.0.0.5,proxy.example",
	}

	tests := []struct {
		name      string
		target    string
		wantProxy string
		wantErr   error
	}{
		{name: "http target uses HTTP_PROXY", target: "http://" + testPublicIP + "/", wantProxy: testPrivateProxyURL},
		{name: "https target uses HTTPS_PROXY", target: "https://" + testPublicIP + "/", wantProxy: testTLSProxyURL},
		{name: "NO_PROXY target is not proxied", target: "https://direct.example/"},
		{name: "loopback target is not proxied", target: "http://127.0.0.1:8080/"},
		{name: "private target is refused", target: "http://10.9.9.9/", wantErr: ErrPrivateIPAddress},
		{
			name: "direct request to the HTTP proxy address is refused", target: "http://10.0.0.5:3128/",
			wantErr: errProxyAddressRefused,
		},
		{
			name: "direct request to the HTTPS proxy default port is refused", target: "https://PROXY.example/",
			wantErr: errProxyAddressRefused,
		},
		{name: "direct request to another port on the proxy host is not refused here", target: "http://10.0.0.5:8080/"},
		{
			name: "full-width spelling of the proxy host is refused", target: "https://ｐｒｏｘｙ.example/",
			wantErr: errProxyAddressRefused,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(cfg, false)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, nil)
			require.NoError(t, err)

			got, err := g.proxy(req)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			if tt.wantProxy == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.wantProxy, got.String())
		})
	}
}

// TestGuardedProxy_ProxiedRequestLine pins that a proxied request cannot name
// a host to the proxy other than the one the pre-flight check judged.
func TestGuardedProxy_ProxiedRequestLine(t *testing.T) {
	t.Parallel()

	cfg := &httpproxy.Config{HTTPProxy: testHTTPProxyURL, HTTPSProxy: testHTTPSProxyURL}
	publicURL := "http://" + testPublicIP + "/jwks.json"

	tests := []struct {
		name    string
		target  string
		host    string
		opaque  string
		wantErr bool
	}{
		{name: "no Host override", target: publicURL},
		{name: "Host equal to the URL host", target: publicURL, host: testPublicIP},
		{name: "Host equal with the default port spelled out", target: publicURL, host: testPublicIP + ":80"},
		{name: "Host differing only in case", target: "http://93.184.215.14.nip.example/", host: "93.184.215.14.NIP.example"},
		{name: "Host naming a private address", target: publicURL, host: testMetadataIP, wantErr: true},
		{name: "Host naming another port", target: publicURL, host: testPublicIP + ":8080", wantErr: true},
		{name: "Host that cannot be canonicalised", target: publicURL, host: testInvalidIDNHost, wantErr: true},
		{name: "https Host override stays inside the tunnel", target: "https://" + testPublicIP + "/", host: testMetadataIP},
		{name: "opaque URL", target: publicURL, opaque: "//169.254.169.254/jwks.json", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(cfg, false)
			g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP(testPublicIP)}}, nil
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, nil)
			require.NoError(t, err)
			req.Host = tt.host
			if tt.opaque != "" {
				req.URL.Opaque = tt.opaque
			}

			got, err := g.proxy(req)
			if tt.wantErr {
				require.ErrorIs(t, err, errProxyTargetMismatch)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, got)
		})
	}
}

// TestGuardedProxy_Proxy_InvalidHost pins that a host name that cannot be
// canonicalised is refused on both the direct and the proxied path.
func TestGuardedProxy_Proxy_InvalidHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cfg       httpproxy.Config
		wantMatch string
	}{
		{name: "direct request", cfg: httpproxy.Config{}, wantMatch: "refusing direct request"},
		{name: "proxied request", cfg: httpproxy.Config{HTTPProxy: testHTTPProxyURL}, wantMatch: errMatchRefusingToProxy},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(&tt.cfg, false)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+testInvalidIDNHost+"/", nil)
			require.NoError(t, err)
			got, err := g.proxy(req)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantMatch)
			assert.Contains(t, err.Error(), "invalid host name")
			assert.Nil(t, got)
		})
	}
}

func TestGuardedProxy_IsProxyAddr(t *testing.T) {
	t.Parallel()

	g := newGuardedProxy(&httpproxy.Config{HTTPSProxy: "http://" + testProxyAddr}, false)

	tests := []struct {
		addr string
		want bool
	}{
		{addr: testProxyAddr, want: true},
		{addr: "PROXY.Example:3128", want: true},
		{addr: "ｐｒｏｘｙ.example:3128", want: true},
		{addr: "proxy.example:80"},
		{addr: "other.example:3128"},
		{addr: "proxy.example"},
		{addr: testInvalidIDNHost + ":3128"},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, g.isProxyAddr(tt.addr))
		})
	}
}

func TestGuardedProxy_IDNProxyHosts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cfg    httpproxy.Config
		target string
	}{
		// Each request is direct: httpproxy never proxies localhost, and the
		// punycode case is an http:// target with only HTTPS_PROXY set.
		{
			name:   "full-width localhost proxy, ASCII direct request",
			cfg:    httpproxy.Config{HTTPSProxy: "https://ｌｏｃａｌｈｏｓｔ:3129"},
			target: "https://localhost:3129/",
		},
		{
			name:   "ASCII localhost proxy, full-width direct request",
			cfg:    httpproxy.Config{HTTPSProxy: "https://localhost:3129"},
			target: "https://ｌｏｃａｌｈｏｓｔ:3129/",
		},
		{
			name:   "punycode proxy, Unicode direct request",
			cfg:    httpproxy.Config{HTTPSProxy: "http://xn--bcher-kva.example:3128"},
			target: "http://bücher.example:3128/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(&tt.cfg, false)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, nil)
			require.NoError(t, err)
			got, err := g.proxy(req)
			require.ErrorIs(t, err, errProxyAddressRefused)
			assert.Nil(t, got)
		})
	}
}

func TestNewGuardedProxy_ProxyAddrs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  httpproxy.Config
		want []string
	}{
		{name: "no proxies", cfg: httpproxy.Config{}, want: []string{}},
		{
			name: "both proxies",
			cfg:  httpproxy.Config{HTTPProxy: testPrivateProxyURL, HTTPSProxy: testTLSProxyURL},
			want: []string{"10.0.0.5:3128", "proxy.example:443"},
		},
		{
			name: "value without a scheme is treated as http",
			cfg:  httpproxy.Config{HTTPSProxy: "Proxy.Example:3128"},
			want: []string{testProxyAddr},
		},
		{
			name: "CGI ignores HTTP_PROXY",
			cfg:  httpproxy.Config{HTTPProxy: testPrivateProxyURL, CGI: true},
			want: []string{},
		},
		{name: "unparsable value is skipped", cfg: httpproxy.Config{HTTPSProxy: "%zz"}, want: []string{}},
		{
			name: "host that cannot be canonicalised is skipped",
			cfg:  httpproxy.Config{HTTPSProxy: "http://" + testInvalidIDNHost + ":3128"},
			want: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := newGuardedProxy(&tt.cfg, false)
			got := make([]string, 0, len(g.proxyAddrs))
			for addr := range g.proxyAddrs {
				got = append(got, addr)
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

// proxySelf stands in for the test proxy's own URL as a request target.
const proxySelf = "<proxy itself>"

// TestHttpClientBuilder_Build_Proxy drives real requests through a test proxy
// listening on loopback, which is itself a private address: with the guard on,
// reaching it proves the configured proxy is exempt from the dial guard.
func TestHttpClientBuilder_Build_Proxy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		allowPrivate   bool
		proxyUntrusted bool
		proxyResolves  bool
		env            func(proxyURL string) mapEnv
		target         string
		host           string
		lookupErr      error
		wantProxied    bool
		wantErr        error
		wantErrMatch   string
	}{
		{
			name:        "guard on: public target goes through private proxy",
			env:         func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:      "http://" + testPublicIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name: "guard on: mixed-case proxy hostname is still exempt from the dial guard",
			env: func(p string) mapEnv {
				return mapEnv{envHTTPProxy: strings.Replace(p, "127.0.0.1", "LocalHost", 1)}
			},
			target:      "http://" + testPublicIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name:        "guard on: lower-case http_proxy is honoured",
			env:         func(p string) mapEnv { return mapEnv{envHTTPProxyLower: p} },
			target:      "http://" + testPublicIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name:         "guard on: private target is refused before reaching the proxy",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       testPrivateTargetURL,
			wantErr:      ErrPrivateIPAddress,
			wantErrMatch: errMatchRefusingToProxy,
		},
		{
			name: "guard on: NO_PROXY target is dialed directly and guarded",
			env: func(p string) mapEnv {
				return mapEnv{envHTTPProxy: p, envNoProxy: testPrivateIP}
			},
			target:  testPrivateTargetURL,
			wantErr: ErrPrivateIPAddress,
		},
		{
			name:         "guard on: direct request to the proxy's own address is refused",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       proxySelf,
			wantErr:      errProxyAddressRefused,
			wantErrMatch: "refusing direct request to proxy address",
		},
		{
			name:          "guard on, proxy resolves targets: hostname goes through the proxy unresolved",
			proxyResolves: true,
			env:           func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:        "http://jwks.unresolvable.invalid/jwks.json",
			wantProxied:   true,
		},
		{
			name:         "guard on: unresolvable hostname is refused by default",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       "http://jwks.unresolvable.invalid/jwks.json",
			lookupErr:    errors.New("no such host"),
			wantErrMatch: "could not resolve host",
		},
		{
			// http.Transport writes the proxy request line from req.Host, so
			// a Host override would otherwise send the proxy to this address.
			name:         "guard on: Host override naming a private address never reaches the proxy",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       "http://" + testPublicIP + "/jwks.json",
			host:         testMetadataIP,
			wantErr:      errProxyTargetMismatch,
			wantErrMatch: errMatchRefusingToProxy,
		},
		{
			name:          "guard on, proxy resolves targets: loopback target is still dialed directly and guarded",
			proxyResolves: true,
			env:           func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:        "http://localhost/jwks.json",
			wantErr:       ErrPrivateIPAddress,
		},
		{
			name:          "guard on, proxy resolves targets: direct request to the proxy's own address is refused",
			proxyResolves: true,
			env:           func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:        proxySelf,
			wantErr:       errProxyAddressRefused,
			wantErrMatch:  "refusing direct request to proxy address",
		},
		{
			name:           "guard on, proxy not trusted: proxy env is ignored and the target dial is guarded",
			proxyUntrusted: true,
			env:            func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:         testPrivateTargetURL,
			wantErr:        ErrPrivateIPAddress,
		},
		{
			name:           "guard off, proxy not trusted: private target still goes through the proxy",
			allowPrivate:   true,
			proxyUntrusted: true,
			env:            func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:         testPrivateTargetURL,
			wantProxied:    true,
		},
		{
			name:         "guard off: private target goes through the proxy",
			allowPrivate: true,
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       testPrivateTargetURL,
			wantProxied:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				// A forward proxy receives the absolute target URL.
				_, _ = io.WriteString(w, "proxied "+r.URL.String())
			}))
			t.Cleanup(proxy.Close)

			// Never consult the host's resolver: a case that expects a lookup
			// sets lookupErr, and any other lookup fails the test.
			client, err := NewHttpClientBuilder().
				WithEnvReader(tt.env(proxy.URL)).
				WithPrivateIPs(tt.allowPrivate).
				WithTrustedProxy(!tt.proxyUntrusted).
				WithProxyResolvesTargets(tt.proxyResolves).
				WithInsecureAllowHTTP(true).
				build(func(_ context.Context, host string) ([]net.IPAddr, error) {
					if tt.lookupErr != nil {
						return nil, tt.lookupErr
					}
					t.Errorf("unexpected lookup of %q", host)
					return nil, errors.New("unexpected lookup")
				}, x509.SystemCertPool)
			require.NoError(t, err)

			target := tt.target
			if target == proxySelf {
				target = proxy.URL + "/jwks.json"
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			require.NoError(t, err)
			req.Host = tt.host
			resp, err := client.Do(req)

			if !tt.wantProxied {
				require.Error(t, err)
				if tt.wantErr != nil {
					assert.ErrorIs(t, err, tt.wantErr)
				}
				if tt.wantErrMatch != "" {
					assert.Contains(t, err.Error(), tt.wantErrMatch)
				} else {
					assert.NotContains(t, err.Error(), "refusing",
						"a NO_PROXY target must be refused by the dial guard, not the proxy check")
				}
				assert.Zero(t, hits.Load(), "the proxy must not be contacted")
				return
			}

			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, "proxied "+tt.target, string(body))
			assert.Equal(t, int32(1), hits.Load())
		})
	}
}

// TestHttpClientBuilder_Build_HTTPSProxySelection checks that an https target
// selects HTTPS_PROXY on the built transport, without needing a CONNECT tunnel.
func TestHttpClientBuilder_Build_HTTPSProxySelection(t *testing.T) {
	t.Parallel()

	for _, allowPrivate := range []bool{false, true} {
		client, err := NewHttpClientBuilder().
			WithEnvReader(mapEnv{envHTTPSProxy: testEgressProxyURL}).
			WithPrivateIPs(allowPrivate).
			WithTrustedProxy(true).
			Build()
		require.NoError(t, err)

		transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
		require.NotNil(t, transport.Proxy)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+testPublicIP+"/jwks.json", nil)
		require.NoError(t, err)
		got, err := transport.Proxy(req)
		require.NoError(t, err)
		require.NotNil(t, got, "allowPrivate=%v", allowPrivate)
		assert.Equal(t, testEgressProxyURL, got.String())
	}
}

// TestHttpClientBuilder_Build_ProxyTrust pins which clients read the proxy
// environment: one that allows private IPs always does, and one that
// disallows them only with WithTrustedProxy.
func TestHttpClientBuilder_Build_ProxyTrust(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		allowPrivate bool
		trusted      bool
		wantProxy    bool
	}{
		{name: "guard on, not trusted", wantProxy: false},
		{name: "guard on, trusted", trusted: true, wantProxy: true},
		{name: "guard off, not trusted", allowPrivate: true, wantProxy: true},
		{name: "guard off, trusted", allowPrivate: true, trusted: true, wantProxy: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, err := NewHttpClientBuilder().
				WithEnvReader(mapEnv{envHTTPSProxy: testEgressProxyURL}).
				WithPrivateIPs(tt.allowPrivate).
				WithTrustedProxy(tt.trusted).
				Build()
			require.NoError(t, err)

			transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
			if !tt.allowPrivate {
				assert.NotNil(t, transport.DialContext, "the dial guard must be installed")
				assert.True(t, transport.DisableKeepAlives)
			}
			if !tt.wantProxy {
				assert.Nil(t, transport.Proxy, "the proxy environment must be ignored")
				return
			}
			require.NotNil(t, transport.Proxy)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+testPublicIP+"/", nil)
			require.NoError(t, err)
			got, err := transport.Proxy(req)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, testEgressProxyURL, got.String())
		})
	}
}

// TestHttpClientBuilder_Build_ZeroValue pins that a zero-value builder builds
// a client, reading the proxy environment from the OS as WithEnvReader(nil)
// does.
func TestHttpClientBuilder_Build_ZeroValue(t *testing.T) {
	t.Parallel()

	for _, trusted := range []bool{false, true} {
		b := HttpClientBuilder{trustedProxy: trusted}
		client, err := b.Build()
		require.NoError(t, err, "trusted=%v", trusted)
		require.NotNil(t, client)
		assert.Equal(t, &env.OSReader{}, client.Transport.(*ValidatingTransport).EnvReader)
	}
}

// HttpClientBuilder must stay comparable: callers may compare builders or use
// them as map keys. This fails to compile if a non-comparable field is added.
var _ = map[HttpClientBuilder]struct{}{}

// TestHttpClientBuilder_Build_ProxyExemptionIsOrderIndependent pins that a
// proxied request does not open the dial-guard exemption to a later direct
// request aimed at the proxy's own address.
func TestHttpClientBuilder_Build_ProxyExemptionIsOrderIndependent(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(proxy.Close)

	client, err := NewHttpClientBuilder().
		WithEnvReader(mapEnv{envHTTPProxy: proxy.URL}).
		WithTrustedProxy(true).
		WithInsecureAllowHTTP(true).
		Build()
	require.NoError(t, err)

	proxied, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+testPublicIP+"/", nil)
	require.NoError(t, err)
	resp, err := client.Do(proxied)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int32(1), hits.Load())

	direct, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.URL+"/", nil)
	require.NoError(t, err)
	_, err = client.Do(direct) //nolint:bodyclose // the request is refused, so there is no body
	require.ErrorIs(t, err, errProxyAddressRefused)
	assert.Equal(t, int32(1), hits.Load(), "the direct request must not reach the proxy")
}

// newConnectProxy starts a forward proxy on loopback that answers CONNECT by
// tunnelling to backendAddr, whatever target the client named, and records
// each CONNECT target.
//
// With proxyCert set, the proxy listens over TLS with that certificate, as an
// https:// proxy.
func newConnectProxy(t *testing.T, backendAddr string, proxyCert *tls.Certificate) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	targets := []string{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		targets = append(targets, r.Host)
		mu.Unlock()

		backend, err := net.Dial("tcp", backendAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = backend.Close()
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		client, buffered, err := hijacker.Hijack()
		if err != nil {
			_ = backend.Close()
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(backend, buffered); done <- struct{}{} }()
		go func() { _, _ = io.Copy(client, backend); done <- struct{}{} }()
		<-done
		_ = client.Close()
		_ = backend.Close()
	}))
	if proxyCert == nil {
		srv.Start()
	} else {
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{*proxyCert}, MinVersion: tls.VersionTLS12}
		// Cases that fail the handshake on purpose would log it.
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
	}
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, targets...)
	}
}

// TestHttpClientBuilder_Build_HTTPSThroughConnectProxy sends https requests
// through a CONNECT proxy with the private-IP guard on, the main production
// path: discovery and JWKS fetches over https behind an egress proxy.
func TestHttpClientBuilder_Build_HTTPSThroughConnectProxy(t *testing.T) {
	t.Parallel()

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "tunnelled")
	}))
	// The public-IP case fails TLS on purpose; keep its handshake error quiet.
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	t.Cleanup(backend.Close)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw}), 0o600))

	tests := []struct {
		name          string
		target        string
		proxyResolves bool
		wantConnect   []string
		wantBody      string
		wantErr       error
	}{
		{
			// httptest's certificate is valid for example.com, so the tunnel
			// completes. The proxy resolves the name, so no local DNS is needed.
			name:          "hostname target is tunnelled end to end",
			target:        "https://example.com/jwks.json",
			proxyResolves: true,
			wantConnect:   []string{testTunnelTarget},
			wantBody:      "tunnelled",
		},
		{
			// The certificate does not cover the IP, so TLS fails after the
			// tunnel is set up; the CONNECT target is what matters here.
			name:        "public IP target is sent to the proxy as CONNECT",
			target:      "https://" + testPublicIP + "/jwks.json",
			wantConnect: []string{testPublicIP + ":443"},
		},
		{
			name:        "private IP target never reaches the proxy",
			target:      "https://" + testPrivateIP + "/jwks.json",
			wantConnect: []string{},
			wantErr:     ErrPrivateIPAddress,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			proxy, connects := newConnectProxy(t, backend.Listener.Addr().String(), nil)

			client, err := NewHttpClientBuilder().
				WithEnvReader(mapEnv{envHTTPSProxy: proxy.URL}).
				WithCABundle(caPath).
				WithTrustedProxy(true).
				WithProxyResolvesTargets(tt.proxyResolves).
				Build()
			require.NoError(t, err)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			switch {
			case tt.wantBody != "":
				require.NoError(t, err)
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				assert.Equal(t, tt.wantBody, string(body))
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			default:
				// The tunnel was set up and TLS then rejected the certificate.
				var hostErr x509.HostnameError
				require.ErrorAs(t, err, &hostErr)
			}
			assert.Equal(t, tt.wantConnect, connects())
		})
	}
}

// TestHttpClientBuilder_Build_RedirectThroughProxy pins that the proxy
// decision is made again on every redirect hop, so a proxy-relayed 302 cannot
// steer the client to a private target or to the proxy itself.
func TestHttpClientBuilder_Build_RedirectThroughProxy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		location func(proxyURL string) string
		wantErr  error
	}{
		{
			name:     "redirect to a private IP is refused",
			location: func(string) string { return testPrivateTargetURL },
			wantErr:  ErrPrivateIPAddress,
		},
		{
			name:     "redirect to the proxy's own address is refused",
			location: func(p string) string { return p + "/admin" },
			wantErr:  errProxyAddressRefused,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			var proxyURL string
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.Redirect(w, r, tt.location(proxyURL), http.StatusFound)
			}))
			t.Cleanup(proxy.Close)
			proxyURL = proxy.URL

			client, err := NewHttpClientBuilder().
				WithEnvReader(mapEnv{envHTTPProxy: proxy.URL}).
				WithTrustedProxy(true).
				WithInsecureAllowHTTP(true).
				Build()
			require.NoError(t, err)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+testPublicIP+"/jwks.json", nil)
			require.NoError(t, err)
			_, err = client.Do(req) //nolint:bodyclose // the redirect is refused, so there is no body
			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, int32(1), hits.Load(), "only the first hop may reach the proxy")
		})
	}
}

// testCA is a throwaway certificate authority for TLS tests that need
// certificates from distinct issuers.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

// issue returns a server certificate for host, an IP literal or a DNS name.
func (ca *testCA) issue(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// systemPool simulates system trust with a fresh pool for each build.
func (ca *testCA) systemPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool, nil
}

// TestHttpClientBuilder_Build_HTTPSProxyCABundle checks trust for both the HTTPS
// proxy and the tunnelled origin in replace and append modes.
func TestHttpClientBuilder_Build_HTTPSProxyCABundle(t *testing.T) {
	t.Parallel()

	originCA := newTestCA(t, "origin CA")
	proxyCA := newTestCA(t, "proxy CA")

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "tunnelled")
	}))
	backend.TLS = &tls.Config{
		Certificates: []tls.Certificate{originCA.issue(t, "example.com")},
		MinVersion:   tls.VersionTLS12,
	}
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	t.Cleanup(backend.Close)
	proxyCert := proxyCA.issue(t, "127.0.0.1")

	tests := []struct {
		name        string
		bundle      [][]byte
		appendRoots *bool
		wantBody    bool
		wantConnect []string
	}{
		{
			name:        "origin CA only: the proxy handshake fails",
			bundle:      [][]byte{originCA.pem()},
			wantConnect: []string{},
		},
		{
			name:        "proxy CA only: the origin handshake fails inside the tunnel",
			bundle:      [][]byte{proxyCA.pem()},
			wantConnect: []string{testTunnelTarget},
		},
		{
			name:        "both CAs: the request succeeds",
			bundle:      [][]byte{originCA.pem(), proxyCA.pem()},
			wantBody:    true,
			wantConnect: []string{testTunnelTarget},
		},
		{
			name:        "origin CA only in append mode: the system pool trusts the proxy",
			bundle:      [][]byte{originCA.pem()},
			appendRoots: new(true),
			wantBody:    true,
			wantConnect: []string{testTunnelTarget},
		},
		{
			name:        "origin CA only in explicit replace mode: the proxy handshake fails",
			bundle:      [][]byte{originCA.pem()},
			appendRoots: new(false),
			wantConnect: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			proxy, connects := newConnectProxy(t, backend.Listener.Addr().String(), &proxyCert)
			var bundle []byte
			for _, b := range tt.bundle {
				bundle = append(bundle, b...)
			}

			builder := NewHttpClientBuilder().
				WithEnvReader(mapEnv{envHTTPSProxy: proxy.URL}).
				WithCABundle(writeTestCABundle(t, bundle)).
				WithTrustedProxy(true).
				WithProxyResolvesTargets(true)
			var client *http.Client
			var err error
			if tt.appendRoots == nil {
				client, err = builder.Build()
			} else {
				client, err = builder.WithAppendSystemRoots(*tt.appendRoots).
					build(net.DefaultResolver.LookupIPAddr, proxyCA.systemPool)
			}
			require.NoError(t, err)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/jwks.json", nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if tt.wantBody {
				require.NoError(t, err)
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				assert.Equal(t, "tunnelled", string(body))
			} else {
				var unknownCA x509.UnknownAuthorityError
				require.ErrorAs(t, err, &unknownCA)
			}
			assert.Equal(t, tt.wantConnect, connects())
		})
	}
}
