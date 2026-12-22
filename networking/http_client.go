// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive-core/env"
)

// HTTPClient is an interface for making HTTP requests.
// This interface is satisfied by *http.Client and allows for dependency injection in testing.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

var privateIPBlocks []*net.IPNet

// HttpTimeout is the timeout for outgoing HTTP requests
const HttpTimeout = 30 * time.Second

// defaultIdleConnTimeout bounds idle keep-alive connections on transports
// created by HttpClientBuilder, matching http.DefaultTransport.
const defaultIdleConnTimeout = 90 * time.Second

// HttpsScheme is the HTTPS scheme
const HttpsScheme = "https"

// HttpScheme is the HTTP scheme
const HttpScheme = "http"

// MaxRedirects bounds how many HTTP redirects an SSRF-guarded client follows
// before giving up. Matches the cap used by the transparent proxy data path.
const MaxRedirects = 10

// ErrRedirectRefused is wrapped by SameHostRedirectPolicy when it declines to
// follow a redirect, so callers can match it with errors.Is.
var ErrRedirectRefused = errors.New("redirect refused")

// SameHostRedirectPolicy returns a value for http.Client.CheckRedirect that
// follows only same-host redirects, refuses HTTPS-to-HTTP downgrades, and caps
// the chain at MaxRedirects.
//
// Any client that fetches a URL derived from an untrusted remote server — auth
// discovery probes, RFC 9728 resource-metadata fetches, OIDC issuer discovery —
// must install this. Validating only the originally-supplied URL is not enough:
// a malicious server can return a 30x that points the request at an internal
// address (cloud IMDS, RFC1918 services), and the host-side client would follow
// it (CWE-918). Restricting redirects to the same host as the original request
// keeps the request on the endpoint the operator actually configured.
//
// This mirrors the data-plane guard in the toolhive proxy transport
// (github.com/stacklok/toolhive pkg/transport/proxy/transparent, followRedirects);
// if you change this policy, check the corresponding guard there too.
func SameHostRedirectPolicy() func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= MaxRedirects {
			return fmt.Errorf("stopped after %d redirects: %w", MaxRedirects, ErrRedirectRefused)
		}
		// via[0] is the original request; CheckRedirect is only invoked once at
		// least one redirect has occurred, so via is never empty.
		original := via[0]
		// Compare host:port (not just hostname): a redirect to a different port
		// on the same host can reach a different internal service (a co-located
		// metadata/admin port), so it must be treated as cross-host.
		if !strings.EqualFold(req.URL.Host, original.URL.Host) {
			return fmt.Errorf("refusing cross-host redirect to %q (original host %q): %w",
				req.URL.Host, original.URL.Host, ErrRedirectRefused)
		}
		if original.URL.Scheme == HttpsScheme && req.URL.Scheme != HttpsScheme {
			return fmt.Errorf("refusing redirect that downgrades from HTTPS to %q: %w",
				req.URL.Scheme, ErrRedirectRefused)
		}
		return nil
	}
}

// Dialer control function for validating addresses prior to connection
func protectedDialerControl(_, address string, _ syscall.RawConn) error {
	err := AddressReferencesPrivateIp(address)
	if err != nil {
		return err
	}

	return nil
}

// NewPrivateIPBlockingDialContext returns a DialContext that refuses to connect
// to private, loopback, or link-local addresses. The check runs after DNS
// resolution on the address actually being dialed, so it also defends against
// DNS rebinding and is re-applied on every redirect hop. Pair it with
// Transport.DisableKeepAlives so a pooled connection cannot skip the check on a
// later request.
//
// Use this on clients that fetch a URL derived from untrusted input when the
// operator-configured target is public; SameHostRedirectPolicy is the
// redirect-following counterpart.
func NewPrivateIPBlockingDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Control: protectedDialerControl}).DialContext
}

// ValidatingTransport is for validating URLs prior to request
type ValidatingTransport struct {
	Transport         http.RoundTripper
	InsecureAllowHTTP bool

	// EnvReader is consulted for INSECURE_DISABLE_URL_VALIDATION. A nil value
	// falls back to the real OS environment, so the zero value of this struct
	// preserves the historical os.Getenv-backed behavior.
	EnvReader env.Reader
}

// RoundTrip validates the request URL prior to forwarding
func (t *ValidatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reader := t.EnvReader
	if reader == nil {
		reader = &env.OSReader{}
	}

	// Skip validation if INSECURE_DISABLE_URL_VALIDATION is set or if InsecureAllowHTTP is true
	if strings.EqualFold(reader.Getenv("INSECURE_DISABLE_URL_VALIDATION"), "true") || t.InsecureAllowHTTP {
		return t.Transport.RoundTrip(req)
	}

	// Check for valid URL specification
	parsedUrl, err := url.Parse(req.URL.String())
	if err != nil {
		return nil, fmt.Errorf("the supplied URL %s is malformed", req.URL.String())
	}

	// Check for HTTPS scheme
	if parsedUrl.Scheme != HttpsScheme {
		return nil, fmt.Errorf("the supplied URL %s is not HTTPS scheme", req.URL.String())
	}

	return t.Transport.RoundTrip(req)
}

// CloseIdleConnections forwards idle-connection cleanup to Transport when it
// supports it.
func (t *ValidatingTransport) CloseIdleConnections() {
	type closeIdler interface{ CloseIdleConnections() }
	if ci, ok := t.Transport.(closeIdler); ok {
		ci.CloseIdleConnections()
	}
}

// fileTokenSource reopens the path on each request so token rotation is observed.
type fileTokenSource string

func (s fileTokenSource) Token() (*oauth2.Token, error) {
	tokenBytes, err := os.ReadFile(string(s)) // #nosec G304 - path is provided by user via CLI flag
	if err != nil {
		return nil, fmt.Errorf("failed to read auth token file: %w", err)
	}

	tokenStr := strings.TrimSpace(string(tokenBytes))
	if tokenStr == "" {
		return nil, fmt.Errorf("auth token file is empty")
	}

	return &oauth2.Token{AccessToken: tokenStr, TokenType: "Bearer"}, nil
}

// createTokenSourceFromFile validates the file at build time, then reads it per request.
func createTokenSourceFromFile(tokenFile string) (oauth2.TokenSource, error) {
	source := fileTokenSource(tokenFile)
	if _, err := source.Token(); err != nil {
		return nil, err
	}
	return source, nil
}

// HttpClientBuilder provides a fluent interface for building HTTP clients
type HttpClientBuilder struct {
	clientTimeout         time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	caCertPath            string
	appendSystemRoots     bool
	authTokenFile         string
	allowPrivate          bool
	insecureAllowHTTP     bool
	trustedProxy          bool
	proxyResolvesTargets  bool
	envReader             env.Reader
}

// NewHttpClientBuilder returns a new HttpClientBuilder
func NewHttpClientBuilder() *HttpClientBuilder {
	return &HttpClientBuilder{
		clientTimeout:         HttpTimeout,
		tlsHandshakeTimeout:   10 * time.Second,
		responseHeaderTimeout: 10 * time.Second,
		envReader:             &env.OSReader{},
	}
}

// NewHostScopedClientBuilder returns an HttpClientBuilder pre-configured with
// the SSRF-guard policy (CWE-918) appropriate for dialing host. By default the
// returned builder blocks plain HTTP and connections to private/loopback/
// link-local IP ranges. Both gates are relaxed automatically for loopback
// hosts (development/testing) and when INSECURE_DISABLE_URL_VALIDATION is set.
//
// allowPrivateIPs widens only the private-IP gate — for example an in-cluster
// provider reachable solely over an RFC-1918 address — without enabling plain
// HTTP for non-loopback hosts. insecureAllowHTTP additionally permits
// plain-HTTP for non-loopback hosts and must never be set in production.
//
// The returned builder is not yet built: callers may chain further options
// (e.g. WithTimeout, WithEnvReader) before calling Build. This is the
// single source of truth for the host-scoped guard policy shared by the
// upstream OAuth2/OIDC providers and the DCR resolver so the two paths cannot
// drift.
func NewHostScopedClientBuilder(host string, allowPrivateIPs, insecureAllowHTTP bool) *HttpClientBuilder {
	return NewHostScopedClientBuilderWithReader(host, allowPrivateIPs, insecureAllowHTTP, &env.OSReader{})
}

// NewHostScopedClientBuilderWithReader is identical to NewHostScopedClientBuilder
// but takes the env.Reader used to evaluate INSECURE_DISABLE_URL_VALIDATION
// explicitly, so callers can inject a fake reader for tests instead of relying
// on a later WithEnvReader call, which would be too late to affect this
// constructor's own allowInsecure computation. The reader stays installed on
// the builder, so Build also reads the proxy variables through it.
func NewHostScopedClientBuilderWithReader(
	host string, allowPrivateIPs, insecureAllowHTTP bool, reader env.Reader,
) *HttpClientBuilder {
	builder := NewHttpClientBuilder().WithEnvReader(reader)
	allowInsecure := IsLocalhost(host) ||
		insecureAllowHTTP ||
		strings.EqualFold(builder.envReader.Getenv("INSECURE_DISABLE_URL_VALIDATION"), "true")
	return builder.
		WithInsecureAllowHTTP(allowInsecure).
		WithPrivateIPs(allowInsecure || allowPrivateIPs)
}

// WithCABundle sets the path of a PEM CA bundle that replaces the system
// roots for TLS verification by default. The same roots verify the origin
// and the TLS connection to an https:// proxy (HTTPS_PROXY=https://...).
// A publicly signed origin or proxy whose CA is missing from the bundle
// fails TLS verification with an unknown-authority error. Use
// WithAppendSystemRoots(true) to add the bundle to the system roots instead.
func (b *HttpClientBuilder) WithCABundle(path string) *HttpClientBuilder {
	b.caCertPath = path
	return b
}

// WithAppendSystemRoots controls whether Build appends the PEM bundle set by
// WithCABundle to the system roots instead of replacing them. It has no effect
// without a bundle, since TLS already uses the system roots in that case.
// If the system certificate pool fails to load in append mode, Build returns
// an error rather than falling back to an empty pool.
//
// With an https:// proxy (HTTPS_PROXY=https://...), keeping the system roots
// allows TLS verification of a publicly trusted proxy alongside an origin
// that uses a private CA from the bundle.
func (b *HttpClientBuilder) WithAppendSystemRoots(appendRoots bool) *HttpClientBuilder {
	b.appendSystemRoots = appendRoots
	return b
}

// WithTokenFromFile sets the auth token file path. Build validates the file
// once; each request reads it again to pick up rotations. An unreadable or empty
// file causes that request to fail rather than reusing a previous token.
func (b *HttpClientBuilder) WithTokenFromFile(path string) *HttpClientBuilder {
	b.authTokenFile = path
	return b
}

// WithPrivateIPs allows connections to private IP addresses
func (b *HttpClientBuilder) WithPrivateIPs(allow bool) *HttpClientBuilder {
	b.allowPrivate = allow
	return b
}

// WithInsecureAllowHTTP allows HTTP (non-HTTPS) URLs
// WARNING: This is insecure and should NEVER be used in production
func (b *HttpClientBuilder) WithInsecureAllowHTTP(allow bool) *HttpClientBuilder {
	b.insecureAllowHTTP = allow
	return b
}

// WithTrustedProxy lets a client that disallows private IPs use the proxy
// named by HTTPS_PROXY or HTTP_PROXY. Without it, such a client ignores the
// proxy environment variables and dials every target directly, behind the
// dial guard. A client that allows private IPs always honours them.
//
// Set it only when the proxy enforces destination-IP policy itself. The
// client checks a proxied target before handing it to the proxy, but the
// proxy resolves the name again and can get a different answer, through
// split-horizon DNS or DNS rebinding, so the client alone cannot keep a
// proxied request off a private address. See Build.
func (b *HttpClientBuilder) WithTrustedProxy(trust bool) *HttpClientBuilder {
	b.trustedProxy = trust
	return b
}

// WithProxyResolvesTargets controls how a proxied request's hostname target is
// checked when private IPs are disallowed and WithTrustedProxy is set. By
// default the client resolves the
// name itself and refuses it if the lookup fails or returns a private
// address, so a host with no DNS for external names cannot fetch from a
// hostname through its egress proxy. With trust set, the client leaves name
// resolution to the proxy and checks only IP-literal targets: the proxy is
// then the only guard against a hostname that points at a private address,
// so set this only when the proxy enforces its own egress policy. It has no
// effect on requests that are not proxied, without WithTrustedProxy, or when
// private IPs are allowed.
func (b *HttpClientBuilder) WithProxyResolvesTargets(trust bool) *HttpClientBuilder {
	b.proxyResolvesTargets = trust
	return b
}

// WithTimeout sets the HTTP client timeout
func (b *HttpClientBuilder) WithTimeout(timeout time.Duration) *HttpClientBuilder {
	b.clientTimeout = timeout
	return b
}

// WithEnvReader sets the env.Reader used to read INSECURE_DISABLE_URL_VALIDATION
// and, when Build runs, HTTPS_PROXY, HTTP_PROXY, NO_PROXY (and their
// lower-case forms) and REQUEST_METHOD. Defaults to the real OS environment;
// inject a fake reader in tests to avoid mutating process-wide state. A nil
// reader is normalized to &env.OSReader{} so callers (including
// NewHostScopedClientBuilderWithReader) can't panic on a nil-interface method
// call.
func (b *HttpClientBuilder) WithEnvReader(reader env.Reader) *HttpClientBuilder {
	if reader == nil {
		reader = &env.OSReader{}
	}
	b.envReader = reader
	return b
}

// Build creates the configured HTTP client.
//
// When private IPs are disallowed, Build installs the per-dial SSRF guard
// (NewPrivateIPBlockingDialContext's check) AND disables HTTP
// keep-alives in the same branch. The guard validates the address on each new
// dial; a pooled, kept-alive connection skips that dial entirely on
// subsequent requests, silently bypassing the check. Pairing the two in each
// branch that installs the guard makes "guard installed with keep-alives left
// on" structurally unreachable rather than merely discouraged in
// documentation. When private
// IPs are allowed, no guard is installed, so keep-alives may remain enabled.
//
// When WithTokenFromFile configures an auth token, the returned client
// automatically installs SameHostRedirectPolicy as CheckRedirect. Without
// this, oauth2.Transport re-adds the Authorization: Bearer header on every
// redirected request, and http.Client follows cross-host redirects by
// default — so a malicious or compromised server could redirect the request
// to an attacker-controlled host and walk off with the bearer token. There is
// no legitimate reason for a bearer-token-carrying client to need to follow a
// cross-host redirect. Callers authenticating via other mechanisms (e.g. a
// custom RoundTripper that adds its own headers) should layer
// SameHostRedirectPolicy themselves if they need the same protection; Build
// otherwise stays redirect-policy-neutral by default.
//
// The client honours HTTPS_PROXY, HTTP_PROXY and NO_PROXY (and their
// lower-case forms), read through the builder's env.Reader when Build runs,
// with the same rules as http.ProxyFromEnvironment: requests to localhost and
// loopback addresses are never proxied. A proxy value that does not parse is
// ignored, as in http.ProxyFromEnvironment, and requests are then dialed
// directly.
//
// When private IPs are allowed, the proxy settings are used with no target
// check. When they are disallowed, the proxy settings are ignored unless
// WithTrustedProxy(true) is set, and every request is dialed directly behind
// the dial guard. The rest of this comment applies to a client that
// disallows private IPs and trusts the proxy.
//
// The dial guard would see the proxy's address rather than the target's, so
// a proxied request is handled differently:
//   - The operator-configured proxy may be dialed even if it is on a private
//     address.
//   - Before the request goes to the proxy, its target host is checked: an IP
//     literal must be public, and a hostname is resolved and refused if it
//     does not resolve or if any address it resolves to is private.
//     WithProxyResolvesTargets(true) skips the lookup and leaves resolution to
//     the proxy; IP-literal targets are still checked.
//   - A plain-HTTP request whose Host override names a different host:port
//     than its URL, or whose URL is opaque, is refused: the proxy would be
//     sent to that host rather than the one checked.
//
// That pre-flight check cannot see the address the proxy itself connects to.
// The proxy resolves the name again and can get a different answer: through
// split-horizon DNS, with no attack needed, or through DNS rebinding. A
// proxied request can therefore still reach a private address. The proxy
// must enforce destination-IP policy itself; that is what WithTrustedProxy
// asserts.
//
// Requests that NO_PROXY excludes are dialed directly and keep the dial-time
// guard. A request that is dialed directly but whose address is a configured
// proxy's host:port is refused, so the proxy's exemption from the dial guard
// cannot be used to reach the proxy as an origin server.
//
// Hosts are compared and resolved in canonical form: lower-cased, with
// non-ASCII names converted by IDNA as http.Transport does. A host name that
// cannot be converted is refused, for direct requests as well as proxied
// ones.
func (b *HttpClientBuilder) Build() (*http.Client, error) {
	return b.build(net.DefaultResolver.LookupIPAddr, x509.SystemCertPool)
}

// build is Build with the proxy pre-flight resolver and system certificate
// pool loader passed in so tests can replace them without builder fields.
func (b *HttpClientBuilder) build(
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error),
	systemCertPool func() (*x509.CertPool, error),
) (*http.Client, error) {
	// A zero-value builder has no reader; fall back to the OS environment as
	// WithEnvReader(nil) does.
	reader := b.envReader
	if reader == nil {
		reader = &env.OSReader{}
	}

	transport := &http.Transport{
		TLSHandshakeTimeout:   b.tlsHandshakeTimeout,
		ResponseHeaderTimeout: b.responseHeaderTimeout,
		IdleConnTimeout:       defaultIdleConnTimeout,
	}

	switch {
	case b.allowPrivate:
		proxyFunc := proxyConfigFromEnv(reader).ProxyFunc()
		transport.Proxy = func(req *http.Request) (*url.URL, error) {
			return proxyFunc(req.URL)
		}
	case b.trustedProxy:
		guard := newGuardedProxy(proxyConfigFromEnv(reader), b.proxyResolvesTargets)
		guard.lookup = lookup
		transport.Proxy = guard.proxy
		transport.DialContext = guard.dialContext
		transport.DisableKeepAlives = true
	default:
		// No Proxy: the proxy environment is ignored, and every dial is
		// guarded.
		transport.DialContext = NewPrivateIPBlockingDialContext()
		transport.DisableKeepAlives = true
	}

	if b.caCertPath != "" {
		caCert, err := os.ReadFile(b.caCertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate bundle: %w", err)
		}

		var caCertPool *x509.CertPool
		if b.appendSystemRoots {
			if systemCertPool == nil {
				systemCertPool = x509.SystemCertPool
			}
			caCertPool, err = systemCertPool()
			if err != nil {
				return nil, fmt.Errorf("failed to load system CA certificate pool: %w", err)
			}
			if caCertPool == nil {
				return nil, fmt.Errorf("failed to load system CA certificate pool: pool is nil")
			}
		} else {
			caCertPool = x509.NewCertPool()
		}
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA certificate bundle")
		}

		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
		}
		transport.TLSClientConfig.RootCAs = caCertPool
	}

	// Start with validation transport
	var clientTransport http.RoundTripper = &ValidatingTransport{
		Transport:         transport,
		InsecureAllowHTTP: b.insecureAllowHTTP,
		EnvReader:         reader,
	}

	// Add auth transport if token file is provided using oauth2.Transport
	if b.authTokenFile != "" {
		tokenSource, err := createTokenSourceFromFile(b.authTokenFile)
		if err != nil {
			return nil, fmt.Errorf("failed to create token source: %w", err)
		}

		// oauth2.Transport wraps our existing transport and adds Bearer token authentication
		clientTransport = &oauth2.Transport{
			Source: tokenSource,
			Base:   clientTransport, // Preserves our ValidatingTransport
		}
	}

	client := &http.Client{
		Transport: clientTransport,
		Timeout:   b.clientTimeout,
	}

	// A bearer token must never be replayed to a redirect target on a
	// different host; see the Build doc comment above.
	if b.authTokenFile != "" {
		client.CheckRedirect = SameHostRedirectPolicy()
	}

	return client, nil
}
