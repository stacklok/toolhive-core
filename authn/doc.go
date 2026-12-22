// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authn validates INBOUND JWT bearer tokens at a resource server.
//
// It performs NO OAuth flows and issues nothing: there is no token endpoint,
// no authorization-code exchange, and no signing of tokens. The package only
// verifies the bearer tokens that clients present.
//
// Validate, Verify and ParseBearer return failures as *Error. An *Error has a
// Code and a Reason that are safe to send to a client. Its Error method also
// returns detail for your logs. Do not send that detail to a client.
// NewValidator and NewTrustSet report construction problems as ordinary errors.
//
// # Overview
//
// A Validator checks tokens from one issuer. Build it with NewValidator from a
// Config. Call ParseBearer on the Authorization header, then call
// Validator.Validate on the token. Validate returns a Principal.
//
// A TrustSet checks tokens from several issuers. It holds one Trust for each
// issuer. Build it with NewTrustSet. Call TrustSet.Verify on the token.
// Verify returns a Principal whose Trust field names the trust that verified
// the token.
//
// ValidateConfig checks a Config and does no network I/O. Use it to reject a
// bad Config at startup when you build the Validator later.
//
// # Defaults
//
// These defaults differ from a verifier that you write by hand.
//
//   - The token must have exp, and sub must not be empty. Set
//     Config.SubjectFallbackClaims to fall back in order to other top-level
//     claims (such as azp, cid, or client_id) when sub is absent; a present
//     empty, null, or non-string sub is still refused.
//   - The iss claim must equal Config.Issuer byte for byte.
//   - Config needs Audiences. To skip the audience check, set
//     AllowAnyAudience. An empty Audiences list alone is an error.
//   - Only RS, PS and ES (256, 384 and 512) and EdDSA are accepted. EdDSA
//     needs an Ed25519 key. The algorithm none and the HMAC algorithms are
//     refused. Config.Algs can narrow the list.
//   - RSA keys under 2048 bits are refused. A token with a crit header is
//     refused.
//   - The clock-skew tolerance is 60 seconds. The maximum is 2 minutes.
//   - Expired tokens are rejected once the clock-skew tolerance ends.
//     Config.ExpiredTokenAdmission is off by default.
//   - A token with a cnf claim is refused. Set AllowCNF to accept it; the
//     token is then treated as a bearer token and its key binding (DPoP or
//     mTLS) is not checked.
//   - A token whose typ is an ID-JAG, Workload Authorization Grant, logout,
//     security event, DPoP or token introspection type is refused with
//     ReasonTokenKind. DeniedTokenTypes adds types to that deny list.
//     AllowMissingTokenType accepts a token without a typ when an allow list is
//     set.
//   - The default HTTP client refuses private addresses. It stops after 15
//     seconds and reads at most 1 MiB. A client that you supply in
//     Config.HTTPClient does not get the private-address check.
//   - Discovery and JWKS fetches follow a redirect only when it keeps the
//     host and port and stays on https when it started there, at most 10 of
//     them. Set Config.Redirects to RedirectsNone to refuse every redirect.
//   - If a JWKS refresh for an unknown kid fails, validation returns
//     CodeUnavailable/ReasonKeysUnavailable (HTTP 503). Recovery attempts
//     suppressed by the one-second refresh limit return the same failure.
//   - Construction fails if discovery or the first JWKS fetch fails. With a
//     KeyProvider, a failed fetch is not fatal. With ProviderOnly, nothing is
//     fetched. Use ParseKeySet to parse a JWKS document into []PublicKey for a
//     KeyProvider under the same acceptance rules as fetched JWKS.
//   - Background JWKS refresh runs every 15 minutes by default, ignoring the
//     issuer's Cache-Control and Expires headers. Set Config.JWKSRefreshInterval
//     to a value from 30 seconds to 24 hours, inclusive. Leave it unset with
//     ProviderOnly.
//   - An unknown kid returns ReasonUnknownKID by default if it remains unknown
//     after up to one rate-limited JWKS refresh. Set Config.UnknownKIDFallback
//     to try eligible keys when no key matches a nonempty kid (with JWKS only,
//     or directly against provider keys with ProviderOnly). Fallback never runs
//     if a key matches the kid, even if that key is unusable or the signature
//     fails. Fallback tries up to 16 eligible keys; if none or more than 16 are
//     eligible, it returns ReasonUnknownKID.
//   - MaxTokenLifetime and MaxJWKSStaleness are off. Turn them on if you need
//     them. MaxJWKSStaleness turns an issuer outage into CodeUnavailable.
//
// # Strict decoding
//
// The header and the payload are decoded strictly, with no option to change
// that. A token is refused as ReasonMalformed if either segment has a member
// name that repeats at any depth, invalid UTF-8, or a lone surrogate escape
// such as \ud800.
//
// RFC 7515 Section 4 lets a parser reject repeated header names or keep the
// last one. This package rejects them, as I-JSON (RFC 7493) does, and applies
// the same rule to the payload. Every parser that reads the signed token then
// sees the same values.
//
// PossiblyOpaque reports false for such a token. The token is a JWT, not an
// opaque token. Introspecting it would let the issuer's own parser decide
// which repeated value it meant.
//
// # What the caller must still do
//
// A valid token is not yet an allowed request. You must still do these things.
//
//   - If you enable Config.ExpiredTokenAdmission, check
//     !p.AdmittedAfterExpiry.IsZero() before starting new operations, granting
//     new access, or loading or exchanging upstream credentials. Do none of
//     these for a principal admitted after expiry. Do not share a Validator
//     or TrustSet configured with this policy with code that ignores
//     AdmittedAfterExpiry. Otherwise valid tokens within Leeway pass normally:
//     AdmittedAfterExpiry is zero and Admit is not called. Set
//     DisableLeeway: true to apply the policy right at exp.
//   - Check scopes. Call Principal.RequireScopes. It checks only the scope
//     claim, or scp when scope is absent. It does not read roles. A token
//     with no scopes fails every RequireScopes call that names a scope. For
//     scope checks performed outside RequireScopes, build the 403 error with
//     InsufficientScopeError.
//   - Choose your own identity claim. Principal.Subject is the sub claim, or
//     the first matching Config.SubjectFallbackClaims value when sub is absent
//     (Principal.Claims and Principal.RawClaim are never modified), and
//     Principal.SubjectClaim records which claim supplied it. A sub claim is
//     unique only within one issuer, and some issuers need another claim.
//     When Config.SubjectFallbackClaims is set, fallback claims must be
//     issuer-controlled and must use a namespace disjoint from sub, or
//     callers must distinguish the identity source via Principal.SubjectClaim
//     (keying on Issuer, SubjectClaim, and Subject) when authorizing requests
//     and matching operations in ExpiredTokenAdmission. RequireClient alone
//     does not separate sub from fallback sources.
//   - Check the client when the audience cannot identify it. Some issuers
//     give every client the same aud. Add the ClientCheck that RequireClient
//     returns to Config.Checks to allow only named clients. Read the client
//     later with ClientCheck.ClientID, which reads the claims the check
//     used. Checks are combined with AND, so a second RequireClient check
//     narrows access. To allow several clients, use one allowed list. For
//     different clients per issuer, set a check on each Trust. Wrap the
//     check in a CheckFunc to exempt tokens such as delegated ones carrying
//     act. That is safe only when the issuer alone mints act. If a client
//     can influence act, for example through token-exchange parameters, it
//     can skip the allow-list.
//   - Qualify every claim by Principal.Trust. A claim such as email or groups
//     means something only for the issuer that signed it. Never compare a
//     claim from one trust with a claim from another.
//   - Read how the token was verified from Principal.Verification, not from
//     your own Config. KeySource says whether an in-process KeyProvider key
//     or a JWKS key checked the signature, Audience is the configured
//     audience that matched, and IssuerEnforced says Config.Issuer was set.
//     The facts are relative to the trust that verified the token. A
//     Principal you build yourself reads as no key source, so extra trust
//     granted on KeySourceProvider fails closed.
//   - Read Principal.Claims as JSON types. A number is a float64. An array is
//     a []any. An object is a map[string]any. For the exact bytes of a claim,
//     such as a large integer or a value you hash, call Principal.RawClaim.
//   - Map errors to responses. Use (*Error).HTTPStatus, not Code.HTTPStatus:
//     only the method on *Error answers missing credentials with 401. When
//     (*Error).MissingCredentials reports true, send a "WWW-Authenticate:
//     Bearer" challenge with no error or error_description parameter (RFC
//     6750 §3.1). It may carry the configured scope, which the MCP
//     authorization specification asks for. Challenge.WriteError does all of
//     this. CodeUnavailable is not an OAuth2
//     error value: return a plain 503. Use PossiblyOpaque to find a token
//     that may be opaque and need introspection.
//   - Add rules with Config.Checks when the built-in rules are not enough.
//
// # Several issuers
//
// TrustSet.Verify reads iss from the token before it checks the signature. It
// uses iss only to choose a trust. The match is exact. Then it verifies the
// token with the Config of that trust alone. It never tries another trust. If
// no trust has that issuer, the error is ReasonUnknownIssuer, and no key is
// tried. You can then pass the token to another verifier.
//
// Each Trust needs an ID that is unique in the set and a Config.Issuer that
// is unique in the set. Two trusts that differ only by a trailing slash in the
// issuer are both refused. Trust.Tag comes back unchanged in Principal.Trust.
//
// A TrustSet's trust list and healthy validators do not change. To add, remove
// or reconfigure trusts, build a new set, swap it in with an atomic.Pointer,
// and call Close on the old set. NewTrustSet returns the set and a
// []TrustError. The set holds every trust that built. A trust that failed to
// build for a reason that may pass, such as an issuer that is down, is kept as
// a placeholder. Its TrustError wraps ErrTrustUnavailable, and its tokens fail
// with CodeUnavailable and ReasonKeysUnavailable. By default the set does not
// retry placeholders; call TrustSet.RetryUnavailable to retry only
// placeholders without disturbing healthy trusts, pass WithUnavailableRetry to
// retry a matched placeholder on Verify after a cooldown, or build a new set
// later. Any other trust that failed to build is not in the set, and its
// tokens fail with ReasonUnknownIssuer. Pass a token to another verifier only
// on ReasonUnknownIssuer, never on CodeUnavailable.
//
// Set Trust.NotAfter to the time when the data of a trust goes stale. After
// that time, its tokens fail with CodeUnavailable and ReasonTrustStale.
//
// A set whose trusts are all ProviderOnly makes no network requests and holds
// no goroutines. It needs no Close.
//
// The next example uses two sets. The first holds the human identity
// providers. It is built once at startup, and a TrustError is fatal. The
// second holds issuers from a directory service. It is rebuilt on a timer.
// WithProviderOnly makes sure that no trust in it fetches keys. WithReservedIssuers
// makes sure that it cannot take over an issuer of the first set.
//
//	humans, errs := authn.NewTrustSet(ctx, humanTrusts)
//	if len(errs) > 0 {
//		log.Fatal(errs[0])
//	}
//
//	var machines atomic.Pointer[authn.TrustSet]
//	rebuild := func() {
//		next, errs := authn.NewTrustSet(ctx, trustsFromDirectory(),
//			authn.WithProviderOnly(),
//			authn.WithReservedIssuers(humanIssuers...))
//		for _, e := range errs {
//			log.Print(e)
//		}
//		if old := machines.Swap(next); old != nil {
//			old.Close()
//		}
//	}
//	rebuild() // before the server accepts requests, then on a timer
//
//	verify := func(ctx context.Context, token string) (authn.Principal, error) {
//		p, err := humans.Verify(ctx, token)
//		var ae *authn.Error
//		if errors.As(err, &ae) && ae.Reason == authn.ReasonUnknownIssuer {
//			return machines.Load().Verify(ctx, token)
//		}
//		return p, err
//	}
//
// # Identity providers
//
// Config.Issuer must be the exact iss value of the tokens. For that reason
// NewValidator and NewTrustSet refuse an issuer with a template placeholder
// such as {tenantid}, which no token carries. The Entra multi-tenant
// issuers common, organizations and consumers are not refused, but no token
// carries them either. Configure one issuer, and so one trust, for each
// tenant.
//
// Microsoft Entra:
//
//   - Set Config.JWKSURL. The v1 issuer is https://sts.windows.net/{tenant}/,
//     but its keys are on login.microsoftonline.com. Use
//     https://login.microsoftonline.com/{tenant}/discovery/keys for v1 tokens
//     and https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys for
//     v2 tokens.
//   - The aud claim has a different form in v1 and v2 tokens. It can be a
//     client ID (a GUID) or an App ID URI such as api://{id}. List every form
//     that your clients receive in Config.Audiences. Matching is byte-exact.
//   - A delegated token has scp, a space-separated string. An app-only token
//     has roles, an array, and no scp. Principal.Scopes never holds roles.
//     Read roles from Principal.Claims.
//   - The typ header of Entra tokens is JWT. Leave AcceptedTokenTypes empty.
//   - An ID token has the client ID as aud. The strongest guard against an ID
//     token is an API audience that is not the ID of any client, together
//     with RequireScopes for at least one scope. An ID token has no scp.
//   - Roles do not separate ID tokens from access tokens. An ID token can
//     carry roles.
//   - Identify a user by the pair tid and oid from Principal.Claims. Do not
//     use sub alone.
//
// Okta:
//
//   - Use a custom authorization server. The issuer is
//     https://{org}.okta.com/oauth2/{id}. Do not use the org authorization
//     server.
//   - Scopes are in scp, an array. Principal.Scopes reads it.
//   - Do not set AcceptedTokenTypes. Do not rely on typ for Okta tokens.
//   - The cid claim is the ID of the client that asked for the token. Read it
//     from Principal.Claims.
//   - A client-credentials token has no user. Its sub is the client ID.
package authn
