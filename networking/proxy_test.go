// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http/httpproxy"
)

// mapEnv is an env.Reader backed by a map, so proxy tests never touch the
// process environment.
type mapEnv map[string]string

func (m mapEnv) Getenv(key string) string { return m[key] }

func (m mapEnv) LookupEnv(key string) (string, bool) {
	v, ok := m[key]
	return v, ok
}

// publicTestIP is a public address used only as a request target. Requests to
// it go to the test proxy, which answers without forwarding, so it is never
// actually contacted.
const publicTestIP = "93.184.215.14"

const (
	envHTTPProxy        = "HTTP_PROXY"
	envHTTPSProxy       = "HTTPS_PROXY"
	testNoProxyHost     = "internal.example"
	testHTTPSProxyURL   = "https://proxy.example"
	testPrivateProxyURL = "http://10.0.0.5:3128"
	testIdPHost         = "idp.example"
	testPrivateTarget   = "http://10.1.2.3/jwks.json"
	testPrivateIP       = "10.1.2.3"
	testPrivateIP2      = "10.0.0.1"
	testPunycodeHost    = "xn--bcher-kva.example"
	testProxyAddr       = "proxy.example:3128"
	testHTTPProxyVal    = "http://h.example:3128"
	testHTTPSProxyVal   = "http://s.example:3128"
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
				envHTTPProxy:  testHTTPProxyVal,
				envHTTPSProxy: testHTTPSProxyVal,
				"NO_PROXY":    testNoProxyHost,
			},
			want: httpproxy.Config{
				HTTPProxy:  testHTTPProxyVal,
				HTTPSProxy: testHTTPSProxyVal,
				NoProxy:    testNoProxyHost,
			},
		},
		{
			name: "lower-case names",
			env: mapEnv{
				"http_proxy":  testHTTPProxyVal,
				"https_proxy": testHTTPSProxyVal,
				"no_proxy":    testNoProxyHost,
			},
			want: httpproxy.Config{
				HTTPProxy:  testHTTPProxyVal,
				HTTPSProxy: testHTTPSProxyVal,
				NoProxy:    testNoProxyHost,
			},
		},
		{
			name: "upper-case wins over lower-case",
			env: mapEnv{
				envHTTPSProxy: "http://upper.example:3128",
				"https_proxy": "http://lower.example:3128",
			},
			want: httpproxy.Config{HTTPSProxy: "http://upper.example:3128"},
		},
		{
			name: "CGI request disables HTTP_PROXY",
			env:  mapEnv{"REQUEST_METHOD": "GET"},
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
		proxy string
		want  string
	}{
		{proxy: "http://proxy.example", want: "proxy.example:80"},
		{proxy: testHTTPSProxyURL, want: "proxy.example:443"},
		{proxy: "socks5://proxy.example", want: "proxy.example:1080"},
		{proxy: "socks5h://proxy.example", want: "proxy.example:1080"},
		{proxy: "http://proxy.example:3128", want: testProxyAddr},
		{proxy: testPrivateProxyURL, want: "10.0.0.5:3128"},
		{proxy: "http://[fd00::1]:3128", want: "[fd00::1]:3128"},
		{proxy: "http://Proxy.Example:3128", want: testProxyAddr},
		{proxy: "https://ｌｏｃａｌｈｏｓｔ:3129", want: "localhost:3129"},
		{proxy: "http://Bücher.example", want: "xn--bcher-kva.example:80"},
	}

	for _, tt := range tests {
		t.Run(tt.proxy, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.proxy)
			require.NoError(t, err)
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
		{host: testPrivateIP2, want: testPrivateIP2},
		{host: "ｌｏｃａｌｈｏｓｔ", want: "localhost"},
		{host: "Bücher.example", want: testPunycodeHost},
		{host: "１０.０.０.１", want: testPrivateIP2},
		{host: "-ü-.example", wantErr: true},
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
		{name: "public IPv4 literal", host: publicTestIP},
		{name: "public IPv6 literal", host: "2606:4700::1"},
		{name: "private IPv4 literal", host: testPrivateIP, wantErr: true, wantPrivIP: true},
		{name: "loopback literal", host: "127.0.0.1", wantErr: true, wantPrivIP: true},
		{name: "link-local metadata literal", host: "169.254.169.254", wantErr: true, wantPrivIP: true},
		{name: "private IPv6 literal", host: "fd00::1", wantErr: true, wantPrivIP: true},
		{name: "hostname resolving to public", host: testIdPHost, lookup: resolveTo(publicTestIP)},
		{
			name: "hostname resolving to private", host: testIdPHost,
			lookup: resolveTo(testPrivateIP2), wantErr: true, wantPrivIP: true,
		},
		{
			name: "hostname with any private address", host: testIdPHost,
			lookup: resolveTo(publicTestIP, "192.168.1.1"), wantErr: true, wantPrivIP: true,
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
				return []net.IPAddr{{IP: net.ParseIP(publicTestIP)}}, nil
			},
		},
		{name: "full-width IP literal is checked as an IP", host: "１０.０.０.１", wantErr: true, wantPrivIP: true},
		{name: "invalid IDN fails closed", host: "-ü-.example", wantErr: true},
		{name: "proxy resolves targets: hostname is not resolved", host: testIdPHost, proxyResolves: true},
		{
			name: "proxy resolves targets: private IP literal still refused", host: testPrivateIP,
			proxyResolves: true, wantErr: true, wantPrivIP: true,
		},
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
		HTTPSProxy: testHTTPSProxyURL,
		NoProxy:    "direct.example,10.0.0.5,proxy.example",
	}

	tests := []struct {
		name      string
		target    string
		wantProxy string
		wantErr   error
	}{
		{name: "http target uses HTTP_PROXY", target: "http://" + publicTestIP + "/", wantProxy: testPrivateProxyURL},
		{name: "https target uses HTTPS_PROXY", target: "https://" + publicTestIP + "/", wantProxy: testHTTPSProxyURL},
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

func TestGuardedProxy_IDNProxyHosts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cfg    httpproxy.Config
		target string
	}{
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
			cfg:    httpproxy.Config{HTTPSProxy: "http://xn--bcher-kva.example:3128", NoProxy: testPunycodeHost},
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
			cfg:  httpproxy.Config{HTTPProxy: testPrivateProxyURL, HTTPSProxy: testHTTPSProxyURL},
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
		name          string
		allowPrivate  bool
		proxyResolves bool
		env           func(proxyURL string) mapEnv
		target       string
		wantProxied  bool
		wantErr      error
		wantErrMatch string
	}{
		{
			name:        "guard on: public target goes through private proxy",
			env:         func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:      "http://" + publicTestIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name: "guard on: mixed-case proxy hostname is still exempt from the dial guard",
			env: func(p string) mapEnv {
				return mapEnv{envHTTPProxy: strings.Replace(p, "127.0.0.1", "LocalHost", 1)}
			},
			target:      "http://" + publicTestIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name:        "guard on: lower-case http_proxy is honoured",
			env:         func(p string) mapEnv { return mapEnv{"http_proxy": p} },
			target:      "http://" + publicTestIP + "/jwks.json",
			wantProxied: true,
		},
		{
			name:         "guard on: private target is refused before reaching the proxy",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       testPrivateTarget,
			wantErr:      ErrPrivateIPAddress,
			wantErrMatch: "refusing to proxy",
		},
		{
			name: "guard on: NO_PROXY target is dialed directly and guarded",
			env: func(p string) mapEnv {
				return mapEnv{envHTTPProxy: p, "NO_PROXY": testPrivateIP}
			},
			target:  testPrivateTarget,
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
			name:          "guard on, proxy resolves targets: unresolvable hostname goes through the proxy",
			proxyResolves: true,
			env:           func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:        "http://jwks.unresolvable.invalid/jwks.json",
			wantProxied:   true,
		},
		{
			name:         "guard on: unresolvable hostname is refused by default",
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       "http://jwks.unresolvable.invalid/jwks.json",
			wantErrMatch: "could not resolve host",
		},
		{
			name:         "guard off: private target goes through the proxy",
			allowPrivate: true,
			env:          func(p string) mapEnv { return mapEnv{envHTTPProxy: p} },
			target:       testPrivateTarget,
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

			client, err := NewHttpClientBuilder().
				WithEnvReader(tt.env(proxy.URL)).
				WithPrivateIPs(tt.allowPrivate).
				WithProxyResolvesTargets(tt.proxyResolves).
				WithInsecureAllowHTTP(true).
				Build()
			require.NoError(t, err)

			target := tt.target
			if target == proxySelf {
				target = proxy.URL + "/jwks.json"
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			require.NoError(t, err)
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
			WithEnvReader(mapEnv{envHTTPSProxy: "http://proxy.example:3128"}).
			WithPrivateIPs(allowPrivate).
			Build()
		require.NoError(t, err)

		transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
		require.NotNil(t, transport.Proxy)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+publicTestIP+"/jwks.json", nil)
		require.NoError(t, err)
		got, err := transport.Proxy(req)
		require.NoError(t, err)
		require.NotNil(t, got, "allowPrivate=%v", allowPrivate)
		assert.Equal(t, "http://proxy.example:3128", got.String())
	}
}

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
		WithInsecureAllowHTTP(true).
		Build()
	require.NoError(t, err)

	proxied, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+publicTestIP+"/", nil)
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
