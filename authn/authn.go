// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive-core/networking"
	httpvalidation "github.com/stacklok/toolhive-core/validation/http"
)

const (
	// defaultLeeway is the clock-skew tolerance applied to exp/nbf/iat when
	// Config.Leeway is zero.
	defaultLeeway = 60 * time.Second
	// maxLeeway is the largest accepted Config.Leeway. A tolerance beyond
	// this stops being "skew" and starts extending token lifetimes.
	maxLeeway = 2 * time.Minute
	// maxAudienceLength bounds a single Config.Audiences entry. Audiences are
	// identifiers, not documents; 1 KiB is far above any real value.
	maxAudienceLength = 1 << 10
	// maxSubjectFallbackClaims bounds Config.SubjectFallbackClaims.
	maxSubjectFallbackClaims = 16
	// maxSubjectFallbackClaimLength bounds a single Config.SubjectFallbackClaims
	// entry. Claim names are short identifiers (or URI-namespaced keys); 256
	// bytes matches maxTrustIDLength.
	maxSubjectFallbackClaimLength = 256
	// maxResponseBody caps discovery and JWKS response bodies. jwx reads the
	// body itself (up to ~1GB); 1 MiB is generous for any legitimate JWKS or
	// discovery document.
	maxResponseBody = 1 << 20
	// The background JWKS refresh cadence is pinned rather than derived from
	// the issuer's Cache-Control/Expires headers.
	defaultJWKSRefreshInterval = 15 * time.Minute
	minJWKSRefreshInterval     = 30 * time.Second
	maxJWKSRefreshInterval     = 24 * time.Hour
	// maxTokenLength bounds the bearer-token length accepted by Validate and
	// ParseBearer.
	maxTokenLength = 16 << 10

	// defaultHTTPTimeout bounds each discovery/JWKS fetch made by the
	// default HTTP client.
	defaultHTTPTimeout = 15 * time.Second
	// constructionTimeout bounds the per-operation network I/O performed
	// during NewValidator (Step 2 Register fetch, Step 3 discovery) so a
	// caller passing context.Background() cannot hang construction
	// indefinitely. It bounds ONLY those fetches — the JWKS cache itself is
	// bound to the validator's lifetime context, never to this timeout.
	constructionTimeout = 30 * time.Second
)

// schemeHTTPS and schemeHTTP are compared against parsed URL schemes.
// validateHTTPSURI treats these as the only two acceptable schemes — an
// allowlist, not a "not https" exclusion — so an unrelated scheme (ftp, file,
// gopher) is always rejected regardless of InsecureAllowHTTP.
const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
)

// Config holds the trusted issuer/audience policy and fetch behavior for a
// Validator. A Config is validated eagerly by NewValidator so that a typo is
// a startup failure, not a 401 on every request.
type Config struct {
	// Issuer is the expected iss claim value. When JWKSURL is empty it is
	// also the base for OIDC discovery ({Issuer}/.well-known/openid-configuration).
	// Must be an https URI unless InsecureAllowHTTP is set.
	//
	// At least one of Issuer or JWKSURL is required. Leaving Issuer EMPTY
	// (only legal alongside an explicit JWKSURL) DISABLES iss verification
	// entirely: any issuer that can present a key from the configured JWKS is
	// accepted. Only do this when the JWKS endpoint itself is the trust
	// boundary.
	Issuer string

	// Audiences lists acceptable aud claim values; a token is accepted when
	// ANY of its aud values matches ANY entry here.
	//
	// Each entry is compared byte-exact against the token's aud values and is
	// validated only as a bounded, control-character-free string: RFC 7519
	// §4.1.3 types aud as StringOrURI, so bare identifiers (an OAuth
	// client_id) and opaque GUIDs (Entra ID) are conformant and accepted.
	//
	// Required and non-empty unless AllowAnyAudience is set.
	Audiences []string

	// AllowAnyAudience disables audience verification. It exists so a
	// deployment with no audience policy can be expressed explicitly rather
	// than by leaving Audiences unset, since a silently absent audience check
	// is how confused-deputy bugs reach production: any token the issuer minted
	// for ANY relying party is accepted by this resource server.
	//
	// Setting it together with a non-empty Audiences is an error, so the two
	// cannot silently disagree.
	AllowAnyAudience bool

	// JWKSURL, when set, points directly at the JWKS endpoint and skips OIDC
	// discovery. Optional. Must be an https URI unless InsecureAllowHTTP is
	// set.
	JWKSURL string

	// Leeway is the clock-skew tolerance applied to exp/nbf/iat. Zero uses
	// the default of 60s; negative is an error; values above 2m are an
	// error.
	Leeway time.Duration

	// DisableLeeway sets the clock-skew tolerance to zero, so exp is enforced
	// exactly. It exists because Leeway == 0 means "use the 60s default", which
	// left no way to ask for no tolerance at all. Setting it together with a
	// non-zero Leeway is an error, so the two cannot silently disagree.
	//
	// IMPORTANT for anyone setting this for parity with a validator that has no
	// leeway: it applies to nbf and iat as well as exp, and this package checks
	// iat (a token issued in the future beyond tolerance is rejected) where many
	// validators do not check it at all. So NEITHER setting is exact parity with
	// such a validator:
	//
	//   - set     → exp and nbf match exactly, but iat becomes zero-tolerance
	//               where the other validator ignores iat entirely, so IdP clock
	//               skew that was previously invisible starts failing.
	//   - unset   → 60s of slack on exp that the other validator does not give.
	//
	// Pick based on which mismatch your deployment can absorb. There is
	// deliberately no separate iat opt-out: adding one before a concrete
	// deployment needs it would be a speculative knob.
	DisableLeeway bool

	// ExpiredTokenAdmission lets otherwise valid tokens be admitted after
	// expiry if the policy's Admit callback allows it. Nil is the default and
	// disables the policy. ExpiredTokenAdmission.MaxAge must exceed the
	// effective Leeway. Admitted tokens have [Principal.AdmittedAfterExpiry] set.
	ExpiredTokenAdmission *ExpiredTokenAdmission

	// MaxJWKSStaleness bounds how long cached JWKS key material stays trusted
	// without a confirmed successful fetch. Negative is an error.
	//
	// Zero DISABLES the bound, and is the default. The bound exists because the
	// cache keeps serving its last good key set after every failed refresh, so a
	// key revoked at the IdP stays trusted for as long as the endpoint is
	// unreachable — the trust window equals the outage length.
	//
	// Enabling it trades availability for that bound: once exceeded, validation
	// fails with CodeUnavailable/ReasonKeysStale, so a prolonged IdP outage
	// becomes an authentication outage instead of an invisible one. Pick a value
	// that reflects how long you are willing to honour a revoked key; hours
	// rather than minutes is usually the right order of magnitude.
	//
	// When the bound is exceeded, validation attempts a synchronous refresh,
	// subject to a one-second minimum between attempts. A shorter bound can
	// therefore reject tokens even when the endpoint is healthy. Keys from a
	// KeyProvider are never considered stale.
	MaxJWKSStaleness time.Duration

	// JWKSRefreshInterval sets the background cadence for fetching JWKS keys.
	// Zero defaults to 15 minutes. [ValidateConfig] rejects negative values
	// and nonzero values outside [30s, 24h] without performing I/O. It must
	// be unset when ProviderOnly is true.
	//
	// The cadence is pinned: issuer Cache-Control and Expires headers do not
	// control re-fetches. Longer intervals can leave revoked keys trusted
	// longer: a non-200 response or parse error defers the next background
	// attempt by the full interval. Short intervals increase polling across
	// trusts and replicas, without jitter or (with the default HTTP client)
	// connection reuse.
	//
	// Background refreshes do not reset MaxJWKSStaleness. When that bound
	// expires, validation attempts a synchronous refresh subject to the
	// one-second refresh limit. A successful synchronous refresh resets the
	// background timer.
	JWKSRefreshInterval time.Duration

	// AcceptedTokenTypes, when non-empty, requires the token's `typ` header to
	// match one of these media types. Comparison is case-insensitive and an
	// `application/` prefix is optional on both sides (RFC 7515 §4.1.9), so
	// "at+jwt" matches a token carrying "application/at+JWT". Whitespace is not
	// trimmed from either side: a padded entry is a configuration error, and a
	// padded `typ` never matches.
	//
	// When AcceptedTokenTypes is empty, a missing `typ` is accepted, as is any
	// string `typ` that is on neither the default deny list nor DeniedTokenTypes,
	// including an empty string. A present non-string `typ` is refused. A
	// default-denied type can be re-allowed by listing it in AcceptedTokenTypes.
	// DeniedTokenTypes adds further types to this deny list. With a non-empty
	// allow list, a missing `typ` is refused unless AllowMissingTokenType is set.
	// RFC 9068 says `typ`
	// MUST identify the access-token media type "application/at+jwt" and SHOULD
	// use its short form "at+jwt". This is not required by default because many
	// IdPs emit "JWT" or omit the header entirely, rather than issuing RFC 9068
	// tokens. Allowing an absent `typ` limits its ability to distinguish JWT kinds.
	//
	// This guards against ID-token substitution — an ID token sharing the
	// issuer, audience, subject and expiry of an access token. Note the AUDIENCE
	// check is the primary defence there, since an ID token's aud is the
	// client_id rather than the resource: this matters most when
	// AllowAnyAudience is set, or when a deployment uses its client_id as the
	// resource audience, because in those cases the audience check cannot tell
	// the two kinds of token apart.
	AcceptedTokenTypes []string

	// AllowMissingTokenType permits a token with no `typ` header when
	// AcceptedTokenTypes is non-empty. A present but empty `typ` is not missing.
	// With no allow list, missing `typ` is already accepted, so this has no effect.
	AllowMissingTokenType bool

	// DeniedTokenTypes adds types to the default deny list; matching tokens are
	// refused with ReasonTokenKind. Entries use the same comparison and validation
	// as AcceptedTokenTypes and must not overlap with that list. A default-denied
	// type may still be re-allowed through AcceptedTokenTypes alone.
	DeniedTokenTypes []string

	// AllowCNF accepts tokens that carry a `cnf` claim. By default they are
	// refused with ReasonTokenKind: they are bound to a key this package does
	// not verify.
	AllowCNF bool

	// SubjectFallbackClaims lists top-level claim names tried in order when a
	// token omits `sub`, for example machine or client_credentials tokens that
	// carry `azp`, `cid`, or `client_id` instead of `sub`. Empty (the default)
	// requires a non-empty string `sub` claim.
	//
	// When configured, `sub` always wins if it is present as a non-empty string.
	// A present `sub` that is empty (""), null, or not a string is refused with
	// ReasonSubject and never falls back: a malformed or empty `sub` is not an
	// omitted `sub`. Only when `sub` is absent are the fallback claims consulted,
	// in configured order, selecting the first string value that is neither empty
	// nor whitespace-only. The selected value is copied verbatim (without trimming)
	// into Principal.Subject. Absent, null, non-string, empty, and whitespace-only
	// fallback values are skipped and never converted to strings; if none yields a
	// subject, validation fails with CodeInvalidToken and ReasonSubject.
	//
	// Principal.Claims and Principal.RawClaim are not modified: no synthetic `sub`
	// claim is inserted, and Config.Checks see the original verified claims.
	// Principal.SubjectClaim records which claim supplied Principal.Subject ("sub"
	// or the matched fallback claim name).
	//
	// Security note: fallback claims must be issuer-controlled. Because fallback
	// places values from another claim into Principal.Subject, a token omitting
	// `sub` with e.g. azp="alice" produces the same (Issuer, Subject) pair as a
	// user token with sub="alice". Only enable this when the issuer guarantees
	// disjoint namespaces between `sub` and the fallback claims, or distinguish
	// the identity source via Principal.SubjectClaim (keying on Issuer,
	// SubjectClaim, and Subject) when authorizing requests and when matching
	// existing operations in [ExpiredTokenAdmission.Admit]; RequireClient alone
	// does not separate `sub` from fallback sources.
	//
	// [ValidateConfig] rejects lists with more than 16 entries and entries that are
	// empty, longer than 256 bytes, invalid UTF-8, contain whitespace, control, or
	// non-printable characters (such as Unicode format characters), repeat an
	// earlier entry, or name reserved non-fallback claims ("sub", "iss", "aud",
	// "exp", "nbf", "iat", "jti", "scope", "scp", "cnf").
	SubjectFallbackClaims []string

	// Algs restricts the accepted signature algorithms to a subset of
	// DefaultAlgs: RS/PS/ES 256/384/512 and "EdDSA", without repeats. Empty
	// means all of them.
	//
	// EdDSA is verified with Ed25519 keys only. A JWKS key on Ed448 or any other
	// OKP curve is refused with ReasonKeyUnsupported, and so is a KeyProvider
	// key that is not an ed25519.PublicKey.
	Algs []string

	// UnknownKIDFallback allows a token whose nonempty kid matches no key to
	// try all eligible keys after a rate-limited JWKS refresh, or directly
	// against provider keys when ProviderOnly is set. The default is false:
	// an unmatched kid returns ReasonUnknownKID after successful recovery
	// still finds no match. A failed JWKS refresh returns CodeUnavailable
	// with ReasonKeysUnavailable and prevents fallback for one second,
	// even for a kid already in the negative cache.
	// Tokens without a kid already try eligible keys regardless of this flag.
	//
	// Fallback respects use, key_ops, alg, key type and curve, and the RSA
	// strength floor. More than 16 eligible keys refuses fallback with
	// ReasonUnknownKID. If a kid matches a key, a bad signature or unusable key
	// is final. Cannot be set together with KeyProvider unless ProviderOnly is
	// also set.
	//
	// Each unknown-kid token can trigger up to 16 signature verifications; the
	// negative cache suppresses repeated JWKS refreshes, not fallback
	// verification. Place rate limiting in front of the validator when
	// enabling this option.
	//
	// Follow RFC 8725 §3.12: use AcceptedTokenTypes and Audiences to distinguish
	// token kinds rather than relying on kid or signing-key separation.
	UnknownKIDFallback bool

	// Redirects sets how redirects on discovery and JWKS fetches are treated.
	// The zero value, RedirectsSameHost, follows redirects to the same host
	// and port, at most networking.MaxRedirects of them, and refuses a
	// redirect to another host or from https to http. Because a redirect to
	// another host is refused, AuthTokenFile is only ever sent to the original
	// host. RedirectsNone refuses every redirect.
	//
	// It applies to the default client and to a caller-supplied HTTPClient
	// whose CheckRedirect is nil. A supplied HTTPClient with its own
	// CheckRedirect keeps it, and Redirects has no effect on it. A
	// ProviderOnly validator fetches nothing, so Redirects has no effect there.
	Redirects RedirectPolicy

	// MaxRemainingLifetime rejects a token whose exp is more than this far
	// after the time of validation, with ReasonLifetime. Unlike MaxTokenLifetime
	// it does not need iat. Zero disables it; negative is an error.
	MaxRemainingLifetime time.Duration

	// Checks are extra rules over the verified claims, run after every
	// built-in check, in order; all must pass. A nil entry is an error.
	Checks []Check

	// MaxTokenLifetime rejects tokens whose exp-iat span exceeds it, when both
	// claims are present. Negative is an error.
	//
	// Zero DISABLES the check, and is the default: a resource server that
	// accepts long-lived tokens today (service-account credentials commonly
	// outlive a day) must not start rejecting them merely by adopting this
	// package. Set it explicitly to opt into a lifetime bound.
	MaxTokenLifetime time.Duration

	// HTTPClient is used for discovery and JWKS fetches. Leave it nil unless you
	// need something the default cannot express: the default is built by
	// toolhive-core's networking package and is secure by default (private-IP
	// dial guard, 15s timeout, the Redirects policy, 1 MiB body cap). It
	// ignores HTTPS_PROXY, HTTP_PROXY and NO_PROXY unless TrustedProxy or
	// AllowPrivateIP is set; see TrustedProxy.
	//
	// IMPORTANT — a supplied client OPTS OUT of the address-level SSRF guard.
	// That guard lives in the transport's DialContext, which this package cannot
	// retrofit onto a client it did not build; AllowPrivateIP, TrustedProxy,
	// ProxyResolvesTargets, CACertPath and CACertMode are likewise ignored when
	// building the client. Build your client with networking.NewHttpClientBuilder()
	// or you will have a weaker configuration than the default. Installing
	// networking.NewPrivateIPBlockingDialContext yourself is equivalent only
	// for a transport that does not use a proxy: with Proxy set, that dialer
	// checks the proxy's address, never the discovery or JWKS endpoint. A
	// proxied client must check each target before handing it to the proxy,
	// as the builder does with WithTrustedProxy, and the proxy itself must
	// enforce destination-IP policy.
	//
	// What IS still enforced for a supplied client: the 1 MiB response-body cap
	// (its Transport is wrapped), plus the Redirects policy and the 15s timeout
	// when the caller left CheckRedirect / Timeout unset — so a bare
	// &http.Client{} cannot silently drop them. Explicit caller values are
	// preserved.
	//
	// To attach a bearer token to the OUTBOUND JWKS/discovery request (an IdP
	// whose JWKS endpoint is itself gated), supply a client whose Transport
	// injects the Authorization header. That RoundTripper must be the innermost
	// one — this package wraps whatever it is given in its body-capping
	// transport, so set it as your client's Transport and let the wrapping
	// happen around it.
	//
	// If your IdP redirects its discovery or JWKS endpoint to another host, set
	// JWKSURL to the final target rather than relaxing the redirect policy.
	HTTPClient *http.Client

	// InsecureAllowHTTP permits http:// Issuer and JWKSURL values. It exists
	// for development and test environments only; never set it in
	// production.
	InsecureAllowHTTP bool

	// AllowPrivateIP permits discovery and JWKS fetches to reach private,
	// loopback, and link-local addresses. It defaults to FALSE, which is what
	// blocks a jwks_uri resolving to cloud instance metadata
	// (169.254.169.254) or an in-cluster address.
	//
	// The check runs on the resolved address at dial time, so it also defends
	// against DNS rebinding and re-applies per redirect hop. A request sent
	// through HTTPS_PROXY or HTTP_PROXY is instead checked before it is
	// handed to the proxy, and DNS rebinding is not covered there; see
	// networking.HttpClientBuilder.Build. Set it only for an issuer that
	// legitimately lives on a private network — an in-cluster OIDC provider,
	// or a test server on localhost.
	//
	// It applies ONLY to the default client. A caller-supplied HTTPClient brings
	// its own dial policy; see that field.
	AllowPrivateIP bool

	// ProxyResolvesTargets lets a proxied discovery or JWKS request go to the
	// egress proxy without first resolving its hostname on this host, for a
	// host with no DNS for external names. The proxy then resolves the name,
	// so set it only when the proxy enforces its own egress policy. IP-literal
	// targets are still checked. It has no effect on requests that are not
	// proxied, or when AllowPrivateIP is set; see
	// networking.HttpClientBuilder.WithProxyResolvesTargets.
	//
	// It applies ONLY to the default client, for the same reason as
	// AllowPrivateIP. It requires TrustedProxy.
	ProxyResolvesTargets bool

	// TrustedProxy lets the default client send discovery and JWKS fetches
	// through the proxy named by HTTPS_PROXY or HTTP_PROXY (NO_PROXY is
	// honoured). Without it, the default client ignores those variables and
	// dials every endpoint directly, behind the private-IP dial guard, unless
	// AllowPrivateIP is set, in which case the proxy variables are always
	// honoured.
	//
	// Set it only when the proxy enforces destination-IP policy itself. The
	// client checks a proxied endpoint before handing it to the proxy: an IP
	// literal must be public, and a hostname must resolve from this host to
	// public addresses only (see ProxyResolvesTargets). But the proxy resolves
	// the name again and can get a different answer, through split-horizon DNS
	// or DNS rebinding, so only the proxy can keep the fetch off a private
	// address. See networking.HttpClientBuilder.WithTrustedProxy.
	//
	// It applies ONLY to the default client, for the same reason as
	// AllowPrivateIP.
	TrustedProxy bool

	// CACertPath optionally points at a PEM CA bundle used to verify the
	// discovery and JWKS endpoints, for an issuer fronted by a private CA. By
	// default it replaces the system roots, so a jwks_uri on a publicly signed
	// host fails TLS verification with an unknown-authority error unless the
	// bundle also trusts that host's CA. With TrustedProxy (or AllowPrivateIP)
	// and an https:// proxy, the same roots also verify the proxy, so in replace
	// mode the bundle must hold the proxy's CA as well as the issuer's. Set
	// CACertMode to CACertsAppend to add the bundle to the system roots instead.
	//
	// It applies ONLY to the default client, for the same reason as
	// AllowPrivateIP.
	CACertPath string

	// CACertMode controls how CACertPath is used. CACertsReplace (the zero
	// value) replaces the system roots when a bundle is supplied. CACertsAppend
	// requires CACertPath and adds the bundle to the system roots, so a publicly
	// trusted https:// proxy can verify alongside an origin using the private CA
	// bundle. If the system certificate pool cannot be loaded in append mode,
	// construction fails without falling back to the bundle alone.
	//
	// The mode and path requirement are validated even with a supplied HTTPClient;
	// neither setting changes that client's TLS configuration.
	CACertMode CACertMode

	// AuthTokenFile optionally points at a file containing a bearer token to
	// attach to the OUTBOUND discovery and JWKS requests, for an IdP whose own
	// endpoints are gated behind auth (mirrors ToolHive's
	// --jwks-auth-token-file). The networking package re-reads the file per
	// request, so a rotated token is picked up without restarting the
	// validator.
	//
	// It applies ONLY to the default client, for the same reason as
	// AllowPrivateIP and CACertPath: it is implemented by networking's HTTP
	// client builder, which cannot be retrofitted onto a caller-supplied
	// HTTPClient.
	AuthTokenFile string

	// KeyProvider optionally supplies verification keys in-process, for an
	// embedded issuer. It is consulted BEFORE the JWKS cache on every
	// validation.
	//
	// A provider MISS falls through to the JWKS when one is configured. A
	// provider REJECTION does not: if the provider offers a key for the token's
	// kid but that key is unusable — a sub-2048-bit modulus, a declared alg that
	// disagrees, a malformed key — validation fails immediately with
	// ReasonKeyUnsupported and the JWKS is never consulted. An unusable key is a
	// permanent condition, so reporting it beats masking it behind a fallback
	// that would end up reporting an unknown kid instead.
	//
	// The practical effect is that an unusable provider key shadows a usable
	// JWKS key under the same kid. That is accepted: in the only topology that
	// has a provider, the provider and the JWKS are the same key source, so the
	// two disagreeing means something is wrong that a silent fallback would
	// hide.
	//
	// Setting it also relaxes construction, because an embedded issuer's JWKS
	// endpoint is characteristically not reachable at the moment the Validator
	// is built:
	//
	//   - OIDC discovery failure becomes non-fatal.
	//   - The first JWKS fetch is no longer required to succeed; key material
	//     is fetched lazily by the background refresh instead.
	//
	// Until that first fetch lands, a token whose kid the provider does not
	// offer fails with CodeUnavailable/ReasonKeysUnavailable rather than being
	// rejected as invalid — the verifier could not make a determination.
	//
	// With no KeyProvider, construction stays fail-closed: discovery and the
	// first JWKS fetch must both succeed or NewValidator returns an error.
	//
	// Set ProviderOnly to drop the discovery and JWKS fallback entirely.
	KeyProvider KeyProvider

	// ProviderOnly makes KeyProvider the only key source: there is no OIDC
	// discovery and no JWKS, so the validator makes no network requests and
	// starts no background refresh. A kid the provider does not offer is
	// ReasonUnknownKID by default; see UnknownKIDFallback for the opt-in.
	// Issuer is still required and still verified.
	//
	// KeyProvider.PublicKeys is called on every validation, so "no network
	// requests" holds only if the provider itself serves from memory.
	//
	// Use it when another component already fetches and caches the issuer's
	// keys, for example keys taken from a directory service, so that the
	// issuer URL is never contacted. It requires KeyProvider, and the settings
	// that only configure fetching (JWKSURL, HTTPClient, CACertPath, CACertMode,
	// AuthTokenFile, AllowPrivateIP, TrustedProxy, ProxyResolvesTargets,
	// MaxJWKSStaleness and JWKSRefreshInterval) must be unset.
	ProviderOnly bool
}

// RedirectPolicy is how redirects on discovery and JWKS fetches are treated.
type RedirectPolicy int

const (
	// RedirectsSameHost follows redirects that keep the original host and port
	// and do not downgrade https to http. It is the default.
	RedirectsSameHost RedirectPolicy = iota
	// RedirectsNone refuses every redirect.
	RedirectsNone
)

// CACertMode controls how a custom CA bundle is used for discovery and JWKS fetches.
type CACertMode int

const (
	// CACertsReplace replaces the system roots when CACertPath is set. It is the default.
	CACertsReplace CACertMode = iota
	// CACertsAppend appends the bundle at CACertPath to the system roots.
	CACertsAppend
)

// jwksState is the atomically published JWKS cache and URL used by Validate.
type jwksState struct {
	cache  *jwkfetch.Cache
	url    string
	cancel context.CancelFunc
}

// Validator verifies inbound JWT bearer tokens against the configured issuer
// and audience policy and the issuer's JWKS key material.
//
// A Validator owns background JWKS refresh goroutines; always call Close when
// it is no longer needed.
type Validator struct {
	// cfg is the validated, default-filled configuration.
	cfg Config
	// policy is the post-verification acceptance policy derived from cfg.
	policy acceptPolicy
	// trustRef identifies the owning trust, if the validator belongs to a TrustSet.
	trustRef TrustRef
	// algs is the accepted signature algorithms: cfg.Algs, or the default
	// allowlist when that is empty.
	algs []string
	// httpClient is used for discovery and JWKS fetches. Its Transport is a
	// limitedTransport, so every response body is capped at maxResponseBody.
	// ownsHTTPClient is true only when httpClient was built internally (not
	// supplied via Config.HTTPClient), so failed construction and Close release
	// its idle connections without affecting caller-owned shared transports.
	httpClient     *http.Client
	ownsHTTPClient bool

	// ctx owns the background JWKS refresh goroutines started by the jwx
	// cache: it is derived from the ctx passed to NewValidator and is
	// canceled by Close.
	ctx    context.Context
	cancel context.CancelFunc
	// closeOnce makes Close idempotent and safe for concurrent use.
	closeOnce sync.Once

	// jwks is the atomically published JWKS cache and resolved URL read by
	// Validate. Populated eagerly during construction or lazily on the first
	// KeyProvider miss when construction skipped network I/O on a canceled
	// buildCtx.
	jwks atomic.Pointer[jwksState]
	// jwksDeferred is true when a hybrid KeyProvider validator deferred JWKS
	// setup because its construction buildCtx was already canceled.
	jwksDeferred atomic.Bool
	// jwksInitSem is a 1-buffered channel serializing deferred JWKS setup while
	// honoring caller context cancellation.
	jwksInitSem chan struct{}
	// deferredJWKSURL, lastDeferredDisc, and lastDeferredDiscErr are guarded by
	// jwksInitSem.
	deferredJWKSURL     string
	lastDeferredDisc    time.Time
	lastDeferredDiscErr error

	// jwksCache, jwksWhitelist, and jwksURL hold the construction-time JWKS
	// objects for internal tests; runtime validation reads v.jwks atomically.
	jwksCache     *jwkfetch.Cache
	jwksWhitelist httprc.MapWhitelist
	jwksURL       string

	// refreshMu serializes the unknown-kid recovery refresh so concurrent
	// unknown-kid validations trigger at most one fetch (H1); lastRefresh is
	// the floor timestamp the second caller sees after blocking on the mutex.
	refreshMu      sync.Mutex
	lastRefresh    time.Time
	lastRefreshErr error // guarded by refreshMu
	// lastSuccess is when a JWKS fetch last SUCCEEDED, as opposed to
	// lastRefresh, which records when one was last attempted. Only a success
	// proves the cached key set reflects the issuer, so the staleness bound
	// keys off this. Guarded by refreshMu.
	lastSuccess time.Time

	// negativeMu guards negativeKids, the bounded negative cache of kids that
	// resolved to no key after a refresh (suppresses repeat fetches for a kid
	// already failed within negativeCacheTTL).
	negativeMu   sync.Mutex
	negativeKids map[string]time.Time
}

// ValidateConfig validates cfg and returns a normalized copy with defaults
// applied. It is exactly the static policy checking and defaulting NewValidator
// performs before it builds anything, exposed on its own.
//
// It exists for a caller that defers construction. A resource server whose issuer
// may not be reachable yet has good reason to build its Validator lazily in the
// background — but that also defers every error, so a plain typo in the issuer or
// a contradictory audience policy would stop being a startup failure and become a
// per-request one, discovered from a log line rather than at deploy time.
// ValidateConfig separates the two: static policy can be rejected synchronously
// while discovery and JWKS work stay asynchronous.
//
// It performs NO I/O. No HTTP client is built, no file is read, no discovery or
// JWKS fetch is made, no cache or goroutine is started, and no context is
// required. cfg is not mutated, every caller-owned slice is cloned, and a
// non-nil [Config.ExpiredTokenAdmission] is copied, so the returned Config
// shares no mutable policy storage with the argument.
//
// A successful return does NOT promise that NewValidator will succeed: everything
// dynamic remains unchecked. Whether CACertPath and AuthTokenFile exist and parse,
// whether the system certificate pool can be loaded in append mode, whether the
// issuer resolves, whether its discovery document is conformant, and whether the
// JWKS is reachable are all still open questions — deliberately, since they are
// precisely the part a deferring caller wants to keep asynchronous.
//
// On failure the zero Config is returned, so a half-defaulted value cannot be used
// by mistake.
func ValidateConfig(cfg Config) (Config, error) {
	return validateConfig(cfg, false)
}

func validateConfig(cfg Config, skipIssuer bool) (Config, error) {
	if skipIssuer && (!cfg.ProviderOnly || cfg.Issuer != "") {
		return Config{}, errors.New("authn: issuerless validation requires provider_only and an empty issuer")
	}
	if skipIssuer && cfg.ExpiredTokenAdmission != nil {
		return Config{}, errors.New("authn: issuerless validation does not allow expired_token_admission")
	}
	if skipIssuer && len(cfg.SubjectFallbackClaims) > 0 {
		return Config{}, errors.New("authn: issuerless validation does not allow subject_fallback_claims")
	}
	// Clone BEFORE validating so the returned Config owns its policy outright.
	// Assigning caller-owned slices or pointers through would let a caller that
	// mutates one afterwards silently rewrite trusted policy — and race Validate
	// while doing it, once the Config reaches a Validator. validate() only reads
	// these, so cloning first is equivalent to cloning after, and safer to keep
	// that way.
	cfg.Audiences = slices.Clone(cfg.Audiences)
	cfg.AcceptedTokenTypes = slices.Clone(cfg.AcceptedTokenTypes)
	cfg.DeniedTokenTypes = slices.Clone(cfg.DeniedTokenTypes)
	cfg.SubjectFallbackClaims = slices.Clone(cfg.SubjectFallbackClaims)
	cfg.Checks = slices.Clone(cfg.Checks)
	cfg.Algs = slices.Clone(cfg.Algs)
	if cfg.ExpiredTokenAdmission != nil {
		admission := *cfg.ExpiredTokenAdmission
		cfg.ExpiredTokenAdmission = &admission
	}
	if err := cfg.validate(skipIssuer); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// NewValidator validates cfg and constructs a Validator.
//
// The ctx argument governs the LIFETIME of the validator's background JWKS
// refresh, not just construction: the refresh goroutines stop when ctx is
// canceled or Close is called. Pass an application-lifetime context, not a
// per-request context.
//
// Construction-time network I/O (discovery and the initial JWKS fetch) is
// separately bounded by an internal timeout, so passing context.Background()
// cannot hang NewValidator indefinitely.
//
// Errors returned here are ordinary construction errors, not the *Error type:
// *Error is reserved for Validate/ParseBearer runtime failures.
func NewValidator(ctx context.Context, cfg Config) (*Validator, error) {
	return newValidator(ctx, nil, cfg, false)
}

// newValidator is NewValidator with optional construction I/O bounds and an
// internal issuerless mode. The validator's lifetime is still ctx.
func newValidator(ctx, buildCtx context.Context, cfg Config, skipIssuer bool) (*Validator, error) {
	return newValidatorInternal(ctx, buildCtx, cfg, skipIssuer, 0)
}

// newValidatorWithRefresh lets tests exercise background refresh with a
// nonzero refreshOverride that skips the 30s minimum after ValidateConfig runs,
// without changing config validation or sharing mutable state.
func newValidatorWithRefresh(ctx, buildCtx context.Context, cfg Config, refreshOverride time.Duration) (*Validator, error) {
	return newValidatorInternal(ctx, buildCtx, cfg, false, refreshOverride)
}

func newValidatorInternal(
	ctx, buildCtx context.Context, cfg Config, skipIssuer bool, refreshOverride time.Duration,
) (*Validator, error) {
	// Validation, defaulting and defensive copying all live in
	// validateConfig (exported via ValidateConfig), so the exported check and
	// the constructor cannot drift into disagreeing about what a valid Config is.
	cfg, err := validateConfig(cfg, skipIssuer)
	if err != nil {
		return nil, err
	}
	if refreshOverride != 0 {
		cfg.JWKSRefreshInterval = refreshOverride
	}

	// A ProviderOnly validator never fetches, so it gets no client.
	var httpClient *http.Client
	if !cfg.ProviderOnly {
		httpClient, err = newHTTPClient(cfg.HTTPClient, httpClientOptions{
			allowPrivateIP:       cfg.AllowPrivateIP,
			trustedProxy:         cfg.TrustedProxy,
			proxyResolvesTargets: cfg.ProxyResolvesTargets,
			caCertPath:           cfg.CACertPath,
			caCertMode:           cfg.CACertMode,
			authTokenFile:        cfg.AuthTokenFile,
			redirects:            cfg.Redirects,
		})
		if err != nil {
			return nil, err
		}
	}

	v := &Validator{
		cfg:            cfg,
		policy:         newAcceptPolicy(cfg),
		algs:           slices.Clone(cfg.Algs),
		httpClient:     httpClient,
		ownsHTTPClient: cfg.HTTPClient == nil && httpClient != nil,
		jwksInitSem:    make(chan struct{}, 1),
	}
	// Deriving the lifetime context before any construction I/O guarantees a
	// validator that can fail construction never leaks refresh goroutines:
	// jwkfetch.NewCache starts them, so on failure the fresh cancel runs before
	// the error return below.
	if len(v.algs) == 0 {
		v.algs = DefaultAlgs()
	}
	v.ctx, v.cancel = context.WithCancel(ctx)

	// init is handed the LIFETIME context: jwkfetch.NewCache permanently binds the
	// httprc controller/worker refresh goroutines to the context it receives,
	// so the cache must be created with v.ctx (which Close cancels), not a
	// short-lived construction context. Per-operation construction network I/O
	// (Step 2 Register fetch, Step 3 discovery) is bounded separately with
	// constructionTimeout inside init; that bound must NOT reach NewCache.
	if err := v.init(v.ctx, buildCtx); err != nil {
		v.cancel()
		if v.ownsHTTPClient {
			v.httpClient.CloseIdleConnections()
		}
		return nil, err
	}

	return v, nil
}

// Close stops the validator's background JWKS refresh by canceling its
// internal context. It is idempotent and safe to call concurrently. It does
// not wait for in-flight fetches to finish.
//
// Validate must not be called after Close; if it is, it fails fast with
// CodeUnavailable rather than blocking. A concurrent Close during an in-flight
// Validate is also safe: cache operations are bound to the validator lifetime,
// so they unblock instead of waiting on a controller that has stopped.
func (v *Validator) Close() {
	v.closeOnce.Do(func() {
		v.cancel()
		if st := v.jwks.Load(); st != nil && st.cancel != nil {
			st.cancel()
		}
		if v.ownsHTTPClient {
			v.httpClient.CloseIdleConnections()
		}
	})
}

// withLifetime derives a context that is canceled when EITHER the request
// context or the validator's lifetime context is done.
//
// This is what keeps a request from outliving the machinery it depends on: the
// jwx cache's controller goroutines are bound to v.ctx, so once Close cancels
// it a cache operation carrying only the request context would wait on a
// receiver that no longer exists.
func (v *Validator) withLifetime(ctx context.Context) (context.Context, context.CancelFunc) {
	merged, cancel := context.WithCancel(ctx)
	// AfterFunc fires immediately when v.ctx is already done, so the
	// already-closed case needs no separate branch.
	stop := context.AfterFunc(v.ctx, cancel)
	return merged, func() {
		stop()
		cancel()
	}
}

// closed reports whether the validator's lifetime context has been canceled,
// either by Close or by cancellation of the context passed to NewValidator.
func (v *Validator) closed() bool {
	return v.ctx.Err() != nil
}

// validate checks cfg and fills in defaults, performing no I/O.
func (c *Config) validate(skipIssuer bool) error {
	// ProviderOnly has its own key-source rules, so check it first: the generic
	// check below would otherwise suggest setting jwks_url, which ProviderOnly
	// forbids.
	if err := c.validateProviderOnly(skipIssuer); err != nil {
		return err
	}
	if err := c.validateHTTPClientOptions(); err != nil {
		return err
	}
	if err := c.validateIssuer(skipIssuer); err != nil {
		return err
	}

	if err := c.validateAudiences(); err != nil {
		return err
	}

	if c.JWKSURL != "" {
		if err := validateHTTPSURI("jwks_url", c.JWKSURL, c.InsecureAllowHTTP); err != nil {
			return err
		}
	}

	if err := c.validateLeeway(); err != nil {
		return err
	}
	if err := validateExpiredTokenAdmission(c.ExpiredTokenAdmission, c.Leeway, c.DisableLeeway); err != nil {
		return err
	}

	// Zero means "no lifetime bound"; it is NOT defaulted. A default cap would
	// reject long-lived tokens that a resource server accepts today, so opting
	// in is the caller's decision.
	if c.MaxTokenLifetime < 0 {
		return fmt.Errorf("authn: max token lifetime must not be negative: %s", c.MaxTokenLifetime)
	}
	// Zero disables the staleness bound, for the same reason: enabling it can
	// turn an issuer outage into an authentication outage.
	if c.MaxJWKSStaleness < 0 {
		return fmt.Errorf("authn: max JWKS staleness must not be negative: %s", c.MaxJWKSStaleness)
	}
	if err := c.validateJWKSRefreshInterval(); err != nil {
		return err
	}
	if c.UnknownKIDFallback && c.KeyProvider != nil && !c.ProviderOnly {
		return errors.New("authn: unknown_kid_fallback cannot be used with both key_provider and JWKS " +
			"(set provider_only or omit key_provider)")
	}
	return c.validateAcceptance()
}

func (c *Config) validateJWKSRefreshInterval() error {
	if c.ProviderOnly {
		return nil // validateProviderOnly already requires it to be unset.
	}
	switch d := c.JWKSRefreshInterval; {
	case d < 0:
		return fmt.Errorf("authn: JWKS refresh interval must not be negative: %s", d)
	case d == 0:
		c.JWKSRefreshInterval = defaultJWKSRefreshInterval
	case d < minJWKSRefreshInterval:
		return fmt.Errorf("authn: JWKS refresh interval %s is below minimum %s", d, minJWKSRefreshInterval)
	case d > maxJWKSRefreshInterval:
		return fmt.Errorf("authn: JWKS refresh interval %s exceeds maximum %s", d, maxJWKSRefreshInterval)
	}
	return nil
}

func (c *Config) validateHTTPClientOptions() error {
	// Without TrustedProxy the default client never proxies, so the setting
	// would be silently ignored.
	if c.ProxyResolvesTargets && !c.TrustedProxy {
		return errors.New("authn: proxy_resolves_targets requires trusted_proxy")
	}
	if c.CACertMode != CACertsReplace && c.CACertMode != CACertsAppend {
		return fmt.Errorf("authn: ca_cert_mode is not a known mode: %d", int(c.CACertMode))
	}
	if c.CACertMode == CACertsAppend && c.CACertPath == "" {
		return errors.New("authn: ca_cert_mode CACertsAppend requires ca_cert_path")
	}
	return nil
}

// validateIssuer checks the issuer, which is optional with an explicit JWKS URL
// or in the internal issuerless ProviderOnly configuration.
func (c *Config) validateIssuer(skipIssuer bool) error {
	if skipIssuer {
		return nil // validateConfig already required ProviderOnly and an empty issuer.
	}
	if c.Issuer == "" {
		if c.JWKSURL == "" {
			return fmt.Errorf("authn: at least one of issuer or jwks_url is required")
		}
		return nil
	}
	if err := validateHTTPSURI("issuer", c.Issuer, c.InsecureAllowHTTP); err != nil {
		return err
	}
	return validateIssuerForm(c.Issuer)
}

// validateProviderOnly checks that a ProviderOnly config has a provider, an
// issuer unless explicitly issuerless, and no fetch-only settings.
func (c *Config) validateProviderOnly(skipIssuer bool) error {
	if !c.ProviderOnly {
		return nil
	}
	if c.KeyProvider == nil {
		return errors.New("authn: provider_only requires a key provider")
	}
	if !skipIssuer && c.Issuer == "" {
		return errors.New("authn: provider_only requires an issuer")
	}
	var set []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"jwks_url", c.JWKSURL != ""},
		{"http_client", c.HTTPClient != nil},
		{"ca_cert_path", c.CACertPath != ""},
		{"ca_cert_mode", c.CACertMode != CACertsReplace},
		{"auth_token_file", c.AuthTokenFile != ""},
		{"allow_private_ip", c.AllowPrivateIP},
		{"trusted_proxy", c.TrustedProxy},
		{"proxy_resolves_targets", c.ProxyResolvesTargets},
		{"max_jwks_staleness", c.MaxJWKSStaleness != 0},
		{"jwks_refresh_interval", c.JWKSRefreshInterval != 0},
	} {
		if f.set {
			set = append(set, f.name)
		}
	}
	if len(set) > 0 {
		return fmt.Errorf("authn: provider_only fetches no keys, so %s must not be set", strings.Join(set, ", "))
	}
	return nil
}

// validateAcceptance checks the settings that feed the acceptance policy.
func (c *Config) validateAcceptance() error {
	if c.MaxRemainingLifetime < 0 {
		return fmt.Errorf("authn: max remaining lifetime must not be negative: %s", c.MaxRemainingLifetime)
	}
	if c.Redirects != RedirectsNone && c.Redirects != RedirectsSameHost {
		return fmt.Errorf("authn: redirects is not a known policy: %d", int(c.Redirects))
	}
	for i, alg := range c.Algs {
		if !slices.Contains(allowedAlgs, alg) || slices.Contains(c.Algs[:i], alg) {
			return fmt.Errorf("authn: algs[%d] is not a supported algorithm or repeats an earlier entry: %q", i, alg)
		}
	}
	if slices.Contains(c.Checks, nil) {
		return errors.New("authn: checks must not contain a nil entry")
	}
	if err := validateTypeEntries("accepted_token_types", c.AcceptedTokenTypes); err != nil {
		return err
	}
	if err := validateTypeEntries("denied_token_types", c.DeniedTokenTypes); err != nil {
		return err
	}
	for i, denied := range c.DeniedTokenTypes {
		if matchesType(denied, c.AcceptedTokenTypes) {
			return fmt.Errorf("authn: denied_token_types[%d] overlaps with accepted_token_types", i)
		}
	}
	return c.validateSubjectFallbackClaims()
}

// disallowedSubjectFallbackClaims are registered JWT / OAuth2 claims that are
// never valid subject fallbacks: `sub` is always checked first, `iss`/`aud`
// would collapse distinct clients into one principal, `jti` changes per token,
// `exp`/`nbf`/`iat` are numeric timestamps, `scope`/`scp` are authorizations,
// and `cnf` is proof-of-possession key binding.
var disallowedSubjectFallbackClaims = []string{
	claimSub, "iss", "aud", "exp", "nbf", "iat", "jti", claimScope, claimSCP, claimCNF,
}

// validateSubjectFallbackClaims checks Config.SubjectFallbackClaims entries.
func (c *Config) validateSubjectFallbackClaims() error {
	if len(c.SubjectFallbackClaims) > maxSubjectFallbackClaims {
		return fmt.Errorf("authn: subject_fallback_claims has %d entries, exceeding maximum %d",
			len(c.SubjectFallbackClaims), maxSubjectFallbackClaims)
	}
	seen := make(map[string]struct{}, len(c.SubjectFallbackClaims))
	for i, name := range c.SubjectFallbackClaims {
		switch {
		case name == "":
			return fmt.Errorf("authn: subject_fallback_claims[%d] must not be empty", i)
		case len(name) > maxSubjectFallbackClaimLength:
			return fmt.Errorf("authn: subject_fallback_claims[%d] length %d exceeds %d byte limit",
				i, len(name), maxSubjectFallbackClaimLength)
		case !utf8.ValidString(name):
			return fmt.Errorf("authn: subject_fallback_claims[%d] %q must be valid UTF-8", i, name)
		case strings.ContainsFunc(name, unicode.IsControl):
			return fmt.Errorf("authn: subject_fallback_claims[%d] %q must not contain control characters", i, name)
		case strings.ContainsFunc(name, unicode.IsSpace):
			return fmt.Errorf("authn: subject_fallback_claims[%d] %q must not contain whitespace", i, name)
		case strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
			return fmt.Errorf("authn: subject_fallback_claims[%d] %q must contain only printable characters", i, name)
		case name == claimSub:
			return fmt.Errorf("authn: subject_fallback_claims[%d] must not be %q (sub is always checked first)", i, claimSub)
		case slices.Contains(disallowedSubjectFallbackClaims, name):
			return fmt.Errorf("authn: subject_fallback_claims[%d] %q is a reserved claim and cannot be used as a subject fallback",
				i, name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("authn: subject_fallback_claims[%d] repeats earlier entry %q", i, name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

// validateLeeway checks the clock-skew tolerance policy and fills in the
// default when neither Leeway nor DisableLeeway was set.
//
// DisableLeeway and a non-zero Leeway are mutually exclusive for the same
// reason AllowAnyAudience and a populated Audiences are: the two must not be
// left to silently disagree about which policy applies.
func (c *Config) validateLeeway() error {
	switch {
	case c.Leeway < 0:
		return fmt.Errorf("authn: leeway must not be negative: %s", c.Leeway)
	case c.DisableLeeway && c.Leeway != 0:
		return fmt.Errorf("authn: DisableLeeway must not be set together with a non-zero leeway %s", c.Leeway)
	case c.Leeway == 0 && !c.DisableLeeway:
		c.Leeway = defaultLeeway
	case c.Leeway > maxLeeway:
		return fmt.Errorf("authn: leeway %s exceeds maximum %s", c.Leeway, maxLeeway)
	}
	return nil
}

// validateAudiences checks the audience policy: exactly one of a non-empty
// Audiences list or AllowAnyAudience must be chosen, and every entry must be a
// safe bounded string.
//
// An empty audience list disables audience verification entirely, so it is
// gated behind AllowAnyAudience rather than being the accidental result of
// leaving a field unset.
func (c *Config) validateAudiences() error {
	switch {
	case len(c.Audiences) == 0 && !c.AllowAnyAudience:
		return fmt.Errorf("authn: at least one audience is required (set AllowAnyAudience to disable audience verification)")
	case len(c.Audiences) > 0 && c.AllowAnyAudience:
		return fmt.Errorf("authn: AllowAnyAudience must not be set together with %d configured audience(s)", len(c.Audiences))
	}
	for i, aud := range c.Audiences {
		if err := validateAudience(aud); err != nil {
			return fmt.Errorf("authn: audiences[%d]: %w", i, err)
		}
	}
	return nil
}

// validateAudience checks a single Config.Audiences entry.
//
// RFC 7519 §4.1.3 types aud as StringOrURI, so an audience need NOT be a URI:
// bare identifiers (an OAuth client_id) and opaque GUIDs (Entra ID) are
// conformant and common. The check is therefore a bounded-string one — length
// plus injection-safety — not a URI-shape one.
func validateAudience(aud string) error {
	if aud == "" {
		return fmt.Errorf("audience must not be empty")
	}
	if len(aud) > maxAudienceLength {
		return fmt.Errorf("audience length %d exceeds %d byte limit", len(aud), maxAudienceLength)
	}
	// Audiences are compared against token claims and may be echoed into logs
	// or headers by consumers; reject CR/LF and other control characters for
	// the same reason validation/http rejects them in header values.
	for _, r := range aud {
		if r == '\r' || r == '\n' || unicode.IsControl(r) {
			return fmt.Errorf("audience must not contain control characters: %q", aud)
		}
	}
	return nil
}

// validateHTTPSURI checks that raw is an absolute URI with a host and no
// fragment, and that its scheme is https unless insecureAllowHTTP is set.
func validateHTTPSURI(field, raw string, insecureAllowHTTP bool) error {
	if err := httpvalidation.ValidateResourceURI(raw); err != nil {
		return fmt.Errorf("authn: %s: %w", field, err)
	}
	// ValidateResourceURI already parsed raw successfully, so the error here
	// is impossible; it is checked rather than ignored to keep errcheck and
	// future edits honest.
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("authn: %s: %w", field, err)
	}
	// Allowlist, not exclusion: InsecureAllowHTTP widens the accepted set from
	// {https} to {https, http}, it does not turn the check into "anything but
	// https". Without this, ValidateResourceURI's scheme-presence-only check
	// left ftp://, file://, and gopher:// passing through whenever the flag
	// was set.
	switch u.Scheme {
	case schemeHTTPS:
		return nil
	case schemeHTTP:
		if insecureAllowHTTP {
			return nil
		}
	}
	return fmt.Errorf("authn: %s must use https scheme (set InsecureAllowHTTP for dev only): %s", field, raw)
}

// validateIssuerForm rejects an issuer with a template placeholder, such as
// the {tenantid} in a multi-tenant discovery document. No token carries one
// in its iss. Percent-encoded braces are rejected too.
func validateIssuerForm(issuer string) error {
	lower := strings.ToLower(issuer)
	if strings.ContainsAny(issuer, "{}") || strings.Contains(lower, "%7b") || strings.Contains(lower, "%7d") {
		return errors.New("authn: issuer contains a template placeholder such as {tenantid}, " +
			"which no token carries: configure one issuer per tenant")
	}
	return nil
}

// init resolves the JWKS URL, starts the jwx cache, and registers the URL with
// it. The ctx passed here is the validator's LIFETIME context (v.ctx):
// jwkfetch.NewCache permanently binds the httprc controller/worker refresh
// goroutines to it, and Close cancels it.
//
// The JWKS URL is resolved BEFORE the httprc client is created so the
// whitelist can include a discovered jwks_uri. All construction network I/O —
// the discovery fetch and the first JWKS fetch inside Register/Refresh — runs
// under a context derived from ctx with constructionTimeout; that bound must
// NOT reach jwkfetch.NewCache.
func (v *Validator) init(ctx, buildCtx context.Context) error {
	if v.cfg.ProviderOnly {
		return nil
	}
	// Construction I/O also stops when buildCtx is done. Only the lifetime ctx
	// reaches jwkfetch.NewCache.
	ioCtx, stopIO := constructionIOContext(ctx, buildCtx)
	defer stopIO()

	// Stop synchronously if construction is already canceled before touching
	// any transport or starting jwkfetch's background worker. A hybrid
	// KeyProvider trust still builds cleanly and defers JWKS setup to the first
	// provider miss so JWKS fallback remains available without startup I/O.
	if done, err := v.handleCanceledInit(ctx, ioCtx, ""); done {
		return err
	}

	// Resolve the JWKS URL first: either the explicit Config.JWKSURL or the
	// jwks_uri discovered from the issuer's OIDC metadata.
	jwksURL := v.cfg.JWKSURL
	if jwksURL == "" {
		// Config.validate guarantees a non-empty Issuer whenever JWKSURL is
		// empty, so discovery always has a base to resolve from here.
		//
		// Bound the discovery fetch so an unresponsive issuer cannot hang
		// NewValidator past constructionTimeout.
		discCtx, cancel := context.WithTimeout(ioCtx, constructionTimeout)
		jwksURI, err := v.discoverWithRetry(discCtx, v.cfg.Issuer)
		cancel()
		switch {
		case err == nil:
			jwksURL = jwksURI
		case v.cfg.KeyProvider != nil && !errors.Is(err, errDiscoveryNotTransient):
			// Startup-race tolerance is for TRANSPORT failures: an embedded
			// issuer's discovery endpoint may not be listening yet, and that is
			// exactly the case a KeyProvider exists to ride out. A REJECTED
			// document (issuer mismatch, missing/non-https jwks_uri) is
			// different — the endpoint answered and the answer is wrong, which
			// is a configuration error, not a race. Tolerating it here would
			// silently abandon JWKS forever: jwksCache stays nil and every
			// token the provider does not offer returns unknown_kid with no
			// evidence beyond one construction-time log line. So only a
			// transient failure is swallowed; a rejected document stays fatal.
			//
			// If construction was canceled while discovery was in flight (and
			// the validator lifetime is still live), defer JWKS initialization
			// to the first provider miss rather than abandoning JWKS fallback.
			if ioCtx.Err() != nil && ctx.Err() == nil {
				v.jwksDeferred.Store(true)
			}
			return nil
		default:
			return err
		}
	}
	// If construction expired during discovery, stop before starting jwkfetch's
	// background worker; a hybrid KeyProvider trust defers JWKS setup so a
	// later provider miss can still initialize it.
	if done, err := v.handleCanceledInit(ctx, ioCtx, jwksURL); done {
		return err
	}

	// The first fetch is construction I/O only; bound it so an unresponsive
	// JWKS endpoint cannot hang NewValidator past constructionTimeout.
	fetchCtx, cancel := context.WithTimeout(ioCtx, constructionTimeout)
	defer cancel()

	refreshErr, err := v.startJWKSCache(ctx, fetchCtx, fetchCtx, jwksURL, true)
	if err != nil {
		if done, cancelErr := v.handleCanceledInit(ctx, ioCtx, jwksURL); done {
			return cancelErr
		}
		return err
	}

	// With a KeyProvider the first fetch is attempted but NOT required: an
	// embedded issuer typically mounts its JWKS route on the very listener that
	// has not started yet, so the fetch here can connection-refuse. Tolerating
	// that failure is what lets construction proceed; the registration stays in
	// place so the background refresh picks the keys up once the endpoint is
	// live, and until then the provider answers.
	//
	// Attempting it (rather than skipping it) matters: when the JWKS IS
	// reachable, a provider miss must fall through to populated key material
	// immediately rather than reporting httprc.ErrNotReady on the first request.
	if v.cfg.KeyProvider != nil {
		return nil
	}

	// Fail closed: with no provider the first fetch must complete during
	// construction, so an unreachable or unparseable JWKS endpoint is a
	// NewValidator error, never a validator with no key material. Refresh forces
	// the fetch synchronously and returns the underlying error (unlike waiting
	// on readiness, which would only report context deadline after background
	// retries).
	return refreshErr
}

// handleCanceledInit reports whether construction I/O is already canceled. For
// a hybrid KeyProvider validator whose lifetime context is still live, it
// defers JWKS setup to the first provider miss and returns (true, nil).
func (v *Validator) handleCanceledInit(lifetime, ioCtx context.Context, jwksURL string) (bool, error) {
	err := ioCtx.Err()
	if err == nil {
		return false, nil
	}
	if v.cfg.KeyProvider != nil {
		if lifetime.Err() == nil {
			if jwksURL != "" {
				v.deferredJWKSURL = jwksURL
			}
			v.jwksDeferred.Store(true)
		}
		return true, nil
	}
	return true, err
}

// startJWKSCache starts the jwkfetch cache bound to lifetime, registers
// jwksURL under regCtx, attempts the initial synchronous fetch under fetchCtx,
// and publishes the cache atomically for Validate. publishLegacyFields is true
// only during single-threaded construction so tests inspecting v.jwksCache,
// v.jwksURL, and v.jwksWhitelist see them without risking post-construction
// data races.
func (v *Validator) startJWKSCache(
	lifetime, regCtx, fetchCtx context.Context, jwksURL string, publishLegacyFields bool,
) (refreshErr, err error) {
	// The httprc client is restricted to fetching only whitelisted URLs: by
	// default httprc.NewClient allows ALL URLs (InsecureWhitelist{}), so we pass
	// a MapWhitelist as defense-in-depth on top of validateHTTPSURI's https
	// scheme check.
	whitelist := httprc.NewMapWhitelist()
	whitelist.Add(jwksURL)

	httprcClient := httprc.NewClient(
		httprc.WithHTTPClient(v.httpClient),
		httprc.WithWhitelist(whitelist),
	)
	// NewCache starts the httprc client (and its refresh goroutines) bound
	// to lifetime; canceling v.ctx via Close stops them. Until a URL is
	// registered the cache is running but idle.
	//
	// WithHTTPClient injects our body-capped, redirect-policed client at
	// the cache level: jwkfetch.Cache.Register builds its own per-resource
	// httprc.Resource and falls back to jwkfetch.DefaultHTTPClient() for any
	// option not supplied here, so this must be passed to NewCache (it is no
	// longer a Register-level option). WithStrictKeySetParsing(false)
	// diverges from the jwx default deliberately: strict parsing fails the
	// ENTIRE key set on the first unusable entry, so an IdP publishing one
	// sub-2048-bit RSA key alongside good ones makes the whole JWKS
	// unparseable.
	cacheCtx, cancelCache := context.WithCancel(lifetime)
	cache, err := jwkfetch.NewCache(cacheCtx, httprcClient,
		jwkfetch.WithHTTPClient(v.httpClient),
		jwkfetch.WithParseOptions(jwk.WithStrictKeySetParsing(false)),
	)
	if err != nil {
		cancelCache()
		return nil, fmt.Errorf("authn: failed to start JWKS cache: %w", err)
	}

	// Clear any non-200 status left behind by a discovery retry before starting
	// the JWKS fetch so lastNonOKStatus reflects the JWKS response only.
	if st := v.lastNonOKStatus(); st != nil {
		st.Store(0)
	}

	// WithConstantInterval pins the refresh cadence regardless of the issuer's
	// Cache-Control/Expires headers. httprc uses WithMinInterval instead on
	// transport errors, so cap that retry delay at the default cadence.
	// WithWaitReady(false) is deliberate: httprc's async Add path retries the
	// first fetch until the context deadline, which would turn every
	// unreachable-JWKS construction error into a constructionTimeout wait; the
	// synchronous Refresh below surfaces the real error immediately instead.
	if err := cache.Register(regCtx, jwksURL,
		jwkfetch.WithConstantInterval(v.cfg.JWKSRefreshInterval),
		jwkfetch.WithMinInterval(min(v.cfg.JWKSRefreshInterval, defaultJWKSRefreshInterval)),
		jwkfetch.WithWaitReady(false),
	); err != nil {
		cancelCache()
		return nil, fmt.Errorf("authn: failed to register JWKS URL %s: %w", jwksURL, err)
	}

	state := &jwksState{cache: cache, url: jwksURL, cancel: cancelCache}
	if publishLegacyFields {
		v.jwksWhitelist = whitelist
		v.jwksURL = jwksURL
		v.jwksCache = cache
	}

	// Attempt the first fetch regardless of whether a KeyProvider is set; only
	// whether a FAILURE is fatal differs.
	refreshErr = v.fetchInitialJWKS(fetchCtx, state)

	// A successful initial fetch is the first freshness proof, regardless of
	// whether a KeyProvider is set: staleness() has to reflect it, or
	// MaxJWKSStaleness's self-correcting refresh never fires. When the initial
	// fetch fails on a hybrid validator, stamp lastRefresh/lastRefreshErr so
	// subsequent misses respect refreshFloor before retrying.
	v.refreshMu.Lock()
	now := time.Now()
	if refreshErr == nil {
		v.lastSuccess = now
	} else {
		v.lastRefresh = now
		v.lastRefreshErr = refreshErr
	}
	v.refreshMu.Unlock()

	v.jwks.Store(state)
	return refreshErr, nil
}

// initDeferredJWKS initializes the JWKS cache on the first KeyProvider miss
// for a hybrid validator whose construction skipped network I/O on a canceled
// buildCtx. Shared discovery and cache setup run against a bounded v.ctx so
// repeated client disconnects cannot abort shared work or bypass refreshFloor,
// while each caller stops waiting promptly if its own ctx is canceled.
func (v *Validator) initDeferredJWKS(ctx context.Context) error {
	if err := acquireSem(ctx, v.jwksInitSem); err != nil {
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: fmt.Errorf("deferred JWKS initialization canceled: %w", err)}
	}

	if v.jwks.Load() != nil || !v.jwksDeferred.Load() {
		<-v.jwksInitSem
		return nil
	}
	if v.closed() {
		<-v.jwksInitSem
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: errors.New("validator is closed")}
	}

	done := make(chan error, 1)
	go func() {
		defer func() { <-v.jwksInitSem }()
		done <- v.runDeferredJWKSInit()
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
			err: fmt.Errorf("deferred JWKS initialization canceled: %w", ctx.Err())}
	}
}

// runDeferredJWKSInit performs one serialized deferred JWKS setup against
// v.ctx. Caller holds v.jwksInitSem.
func (v *Validator) runDeferredJWKSInit() error {
	jwksURL, err := v.resolveDeferredJWKSURL()
	if err != nil {
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable, err: err}
	}

	initCtx, cancel := context.WithTimeout(v.ctx, constructionTimeout)
	defer cancel()

	refreshErr, regErr := v.startJWKSCache(v.ctx, initCtx, initCtx, jwksURL, false)
	if regErr != nil {
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable, err: regErr}
	}
	v.jwksDeferred.Store(false)
	if refreshErr != nil {
		// The cache is registered and published with lastRefresh stamped by
		// startJWKSCache; return CodeUnavailable now so the failing init does
		// not immediately retry, while later misses recover via refreshOnce
		// once refreshFloor elapses.
		return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable, err: refreshErr}
	}
	return nil
}

// resolveDeferredJWKSURL returns the configured/cached JWKS URL or performs
// rate-limited OIDC discovery against v.ctx for a deferred hybrid validator.
// Caller holds v.jwksInitSem.
func (v *Validator) resolveDeferredJWKSURL() (string, error) {
	if v.deferredJWKSURL != "" {
		return v.deferredJWKSURL, nil
	}
	if v.cfg.JWKSURL != "" {
		v.deferredJWKSURL = v.cfg.JWKSURL
		return v.deferredJWKSURL, nil
	}
	if !v.lastDeferredDisc.IsZero() && time.Since(v.lastDeferredDisc) < refreshFloor {
		return "", v.lastDeferredDiscErr
	}
	discCtx, cancel := context.WithTimeout(v.ctx, constructionTimeout)
	jwksURL, err := v.discoverWithRetry(discCtx, v.cfg.Issuer)
	cancel()
	if err != nil {
		v.lastDeferredDisc = time.Now()
		v.lastDeferredDiscErr = err
		return "", err
	}
	v.deferredJWKSURL = jwksURL
	return jwksURL, nil
}

// constructionIOContext derives a context from lifetime that is also canceled
// when buildCtx is done. If buildCtx is already done, the derived context is
// canceled synchronously so pre-canceled construction never races AfterFunc.
func constructionIOContext(lifetime, buildCtx context.Context) (context.Context, func()) {
	if buildCtx == nil {
		return lifetime, func() {}
	}
	ioCtx, cancel := context.WithCancel(lifetime)
	if buildCtx.Err() != nil {
		cancel()
		return ioCtx, cancel
	}
	stop := context.AfterFunc(buildCtx, cancel)
	return ioCtx, func() {
		stop()
		cancel()
	}
}

// fetchInitialJWKS performs the synchronous initial JWKS fetch and verifies
// the key set is readable from the cache.
func (v *Validator) fetchInitialJWKS(ctx context.Context, st *jwksState) error {
	if err := v.refreshJWKSState(ctx, st); err != nil {
		// httprc reports non-200 responses with ErrUnexpectedStatusCode and
		// puts the code in the message text only; attach the observed status
		// so isTransientBuild applies the same rule as discovery.
		if errors.Is(err, httprc.ErrUnexpectedStatusCode()) {
			if status := v.lastNonOKStatus(); status != nil {
				if code := int(status.Load()); code != 0 {
					err = &httpStatusError{code: code, err: err}
				}
			}
		}
		return fmt.Errorf("authn: failed to fetch JWKS from %s: %w", st.url, err)
	}
	if _, err := v.lookupJWKSState(ctx, st); err != nil {
		return fmt.Errorf("authn: JWKS from %s unavailable after fetch: %w", st.url, err)
	}
	return nil
}

// httpStatusError records an unexpected HTTP status code from a construction
// fetch (OIDC discovery or the first JWKS fetch) without changing the
// underlying error text.
type httpStatusError struct {
	code int
	err  error
}

func (e *httpStatusError) Error() string { return e.err.Error() }
func (e *httpStatusError) Unwrap() error { return e.err }

// lastNonOKStatus returns the atomic status slot on v's limitedTransport, if any.
func (v *Validator) lastNonOKStatus() *atomic.Int32 {
	if lt, ok := v.httpClient.Transport.(limitedTransport); ok {
		return lt.lastStatus
	}
	return nil
}

// errRedirectRefused is returned by the refuse-all CheckRedirect policy that
// RedirectsNone installs. http.ErrUseLastResponse is NOT an error condition — it
// tells the http.Client to hand the 3xx response back to the caller — so using
// it here made a refused redirect surface as a confusing downstream failure
// (discovery reporting "returned status 302", JWKS a parse error) with no
// mention of a redirect anywhere. Returning a real error fails the request
// instead.
type errRedirectRefused struct {
	target string
}

func (e *errRedirectRefused) Error() string {
	return fmt.Sprintf("authn: refused to follow redirect to %s (configure the final target directly)", e.target)
}

// refuseRedirects is the http.Client.CheckRedirect policy for RedirectsNone.
func refuseRedirects(req *http.Request, _ []*http.Request) error {
	return &errRedirectRefused{target: req.URL.String()}
}

// redirectPolicy returns the CheckRedirect for a RedirectPolicy. A redirect to
// another host is always refused: a jwks_uri that 302s elsewhere should be
// configured as its final target instead.
func redirectPolicy(p RedirectPolicy) func(*http.Request, []*http.Request) error {
	if p == RedirectsSameHost {
		return networking.SameHostRedirectPolicy()
	}
	return refuseRedirects
}

// httpClientOptions are the Config settings that build the default client.
// Except for redirects, they are ignored for a supplied client.
type httpClientOptions struct {
	allowPrivateIP       bool
	trustedProxy         bool
	proxyResolvesTargets bool
	caCertPath           string
	caCertMode           CACertMode
	authTokenFile        string
	redirects            RedirectPolicy
}

// newHTTPClient returns base when non-nil, else a secure-by-default client
// built by the networking package. In both cases the transport is wrapped so
// response bodies are capped at maxResponseBody.
//
// The DEFAULT client carries networking's address-level SSRF guard: a
// net.Dialer.Control hook that refuses private, loopback, and link-local
// addresses AFTER DNS resolution, so a jwks_uri resolving to cloud instance
// metadata (169.254.169.254) or an in-cluster address is not fetched. That guard
// is why the default path must not be the weak one — the https scheme check and
// redirect refusal alone do not classify the address a name resolves to.
//
// opts.authTokenFile, when non-empty, attaches a bearer token (re-read from the
// file on each request by networking) to outbound discovery/JWKS requests,
// for an IdP whose own endpoints are gated. networking.Build() installs
// SameHostRedirectPolicy whenever a token file is set, so the token is not
// replayed to a different host — and the CheckRedirect override just below
// replaces it with authn's redirect policy, so the token is never replayed to
// a different host under either policy.
//
// For a SUPPLIED client, a nil CheckRedirect is replaced with the policy that
// opts.redirects selects (same host by default) and a zero Timeout with
// defaultHTTPTimeout, so a bare &http.Client{} cannot silently drop the
// redirect policy or the fetch bound. Explicit caller values for either field
// are preserved. The dial guard and AuthTokenFile CANNOT be retrofitted onto a
// supplied client's transport, though: see the Config.HTTPClient docs.
func newHTTPClient(base *http.Client, opts httpClientOptions) (*http.Client, error) {
	redirects := opts.redirects
	if base == nil {
		built, err := networking.NewHttpClientBuilder().
			WithPrivateIPs(opts.allowPrivateIP).
			WithTrustedProxy(opts.trustedProxy).
			WithProxyResolvesTargets(opts.proxyResolvesTargets).
			WithCABundle(opts.caCertPath).
			WithAppendSystemRoots(opts.caCertMode == CACertsAppend).
			WithTokenFromFile(opts.authTokenFile).
			WithInsecureAllowHTTP(true). // scheme policy is enforced by validateHTTPSURI
			WithTimeout(defaultHTTPTimeout).
			Build()
		if err != nil {
			return nil, fmt.Errorf("authn: failed to build HTTP client: %w", err)
		}
		built.CheckRedirect = redirectPolicy(redirects)
		base = built
	}
	// A zero-value client has a nil Transport and would use
	// http.DefaultTransport; wrap that instead so the cap always applies.
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	capped := *base
	capped.Transport = limitedTransport{base: rt, lastStatus: new(atomic.Int32)}
	// Enforce the redirect policy and timeout for a supplied client that
	// left them unset, preserving an explicit caller policy.
	if capped.CheckRedirect == nil {
		capped.CheckRedirect = redirectPolicy(redirects)
	}
	if capped.Timeout == 0 {
		capped.Timeout = defaultHTTPTimeout
	}
	return &capped, nil
}

// limitedTransport caps response bodies at maxResponseBody and records the
// latest non-200 HTTP status code so construction can classify JWKS status
// errors the same way as discovery. The cap lives at the transport (rather than
// in each caller) because jwx reads the response body itself and would
// otherwise accept up to ~1GB.
type limitedTransport struct {
	base       http.RoundTripper
	lastStatus *atomic.Int32 // zero means no non-200 status recorded
}

// RoundTrip implements http.RoundTripper.
func (t limitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp != nil {
		// net/http parses three-digit status codes. A supplied transport can
		// return an arbitrary int, so check the range before narrowing it.
		if code := resp.StatusCode; t.lastStatus != nil && code >= 100 && code <= 999 && code != http.StatusOK {
			t.lastStatus.Store(int32(code))
		}
		if resp.Body != nil {
			resp.Body = &limitedBody{body: resp.Body}
		}
	}
	return resp, nil
}

// CloseIdleConnections forwards idle-connection cleanup through the wrapped
// transport chain (including *oauth2.Transport) when the underlying transport
// supports it.
func (t limitedTransport) CloseIdleConnections() {
	closeIdleRoundTripper(t.base)
}

func closeIdleRoundTripper(rt http.RoundTripper) {
	type closeIdler interface{ CloseIdleConnections() }
	for rt != nil {
		if ci, ok := rt.(closeIdler); ok {
			ci.CloseIdleConnections()
			return
		}
		if ot, ok := rt.(*oauth2.Transport); ok {
			rt = ot.Base
			continue
		}
		return
	}
}

// limitedBody is a response body that fails the read with a terminal error once
// more than maxResponseBody bytes would be delivered. It never silently
// truncates: a caller that exceeds the cap gets an explicit "exceeds limit"
// error rather than a misleading downstream JSON parse failure (matching the
// explicit-limit style of validation/http). A body of exactly maxResponseBody
// bytes is delivered in full with a clean io.EOF; one byte more is an error.
// Any legitimate JWKS or discovery document is far below the cap.
type limitedBody struct {
	body io.ReadCloser
	read int
	// eof records that the underlying body returned io.EOF, so a body of
	// exactly maxResponseBody bytes terminates cleanly instead of erroring.
	eof bool
}

// Read implements io.Reader. It delivers at most the remaining budget. When the
// budget is exactly consumed it reads one extra byte from the underlying body
// to distinguish "exactly at the cap, then EOF" (clean) from "more data than
// the cap" (terminal error).
func (b *limitedBody) Read(p []byte) (int, error) {
	if b.read >= maxResponseBody {
		if b.eof {
			return 0, io.EOF
		}
		// Budget exhausted; determine whether the body actually has more data.
		// A zero-length Read is legal but some readers return (0, nil), so read
		// a single byte to get a definitive answer.
		var one [1]byte
		n, err := b.body.Read(one[:])
		if n > 0 {
			return 0, fmt.Errorf("authn: response body exceeds %d byte limit", maxResponseBody)
		}
		if err == io.EOF {
			b.eof = true
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		// (0, nil): nothing available right now; report progress and let the
		// caller retry — the budget is still fully consumed.
		return 0, nil
	}
	if remaining := maxResponseBody - b.read; len(p) > remaining {
		p = p[:remaining]
	}
	n, err := b.body.Read(p)
	b.read += n
	if err == io.EOF {
		b.eof = true
	}
	return n, err
}

// Close implements io.Closer.
func (b *limitedBody) Close() error {
	return b.body.Close()
}
