// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Fixed, client-safe error_description values. They are the only description
// text a Challenge sends; the wrapped error behind an *Error is never read.
const (
	descInvalidRequest    = "the request is malformed"
	descInvalidToken      = "the access token is not valid"
	descInsufficientScope = "the access token lacks a required scope"
)

// wellKnownProtectedResource is the path segment RFC 9728 §3.1 inserts between
// the host and the path of the resource identifier.
const wellKnownProtectedResource = "/.well-known/oauth-protected-resource"

// Challenge builds the RFC 6750 "WWW-Authenticate: Bearer" challenge and the
// error response for an error returned by this package. The zero value is
// usable: it adds no realm, resource_metadata or scope, so missing credentials
// get a bare "Bearer" challenge.
//
// Only Code, Reason, the scopes of an *Error and, for CodeUnavailable, the
// Retry-After derived from RetryAfter are put on the wire. The message and the
// wrapped error behind it are never read.
type Challenge struct {
	// Realm is sent as the realm parameter. Empty leaves it out, as does a
	// value containing a control character.
	Realm string
	// ResourceURL is the resource identifier from which the RFC 9728 §3.1
	// resource_metadata URL is derived. Empty leaves resource_metadata out, as
	// does a value that is not an http or https URL with a host or that has a
	// fragment. A path of "/" is treated as empty and a query is kept.
	ResourceURL string
	// Scopes is sent as the scope parameter of missing-credentials,
	// invalid_request and invalid_token challenges. The MCP authorization
	// specification asks for it on the first 401, so a client can choose the
	// scopes to request. It is left out when empty or when any entry is not an
	// RFC 6749 §3.3 scope-token. An insufficient_scope challenge uses the
	// scopes the error requires instead.
	Scopes []string
}

// Header returns the WWW-Authenticate header value for err, or "" when no
// challenge applies. err may wrap an *Error.
//
// The result depends on the *Error:
//   - Missing credentials (see (*Error).MissingCredentials): realm,
//     resource_metadata and scope only, with no error, error_description or
//     reason (RFC 6750 §3.1).
//   - CodeUnavailable: "", because a 503 carries no challenge.
//   - Otherwise: realm, resource_metadata, scope, error, error_description and
//     reason, in that order. The error is invalid_request, invalid_token or
//     insufficient_scope; an unknown Code is sent as invalid_token. reason is
//     left out unless the Reason is a non-empty RFC 9110 token, which keeps
//     header injection out of the challenge.
//
// An err that is not an *Error also returns "".
func (c Challenge) Header(err error) string {
	ae := asError(err)
	if ae == nil || ae.Code == CodeUnavailable {
		return ""
	}

	params := c.baseParams()
	scopes := c.Scopes
	if ae.Code == CodeInsufficientScope && !ae.MissingCredentials() {
		scopes = ae.RequiredScopes()
	}
	if scope, ok := joinScopes(scopes); ok {
		params = append(params, param("scope", scope))
	}
	if !ae.MissingCredentials() {
		code, desc := wireError(ae.Code)
		params = append(params, param("error", code), param("error_description", desc))
		if reason := wireReason(ae.Reason); reason != "" {
			params = append(params, param("reason", reason))
		}
	}

	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

// WriteError writes the error response for err. The status is
// (*Error).HTTPStatus and every response carries Cache-Control: no-store.
//
//   - Missing credentials: 401 with the Header challenge, which has no error
//     parameter, and no body.
//   - CodeUnavailable: 503 with Retry-After in whole seconds, rounded up and at
//     least 1, no WWW-Authenticate header and no body.
//   - An err that is not an *Error: 500 with no challenge and no body.
//   - Otherwise: the status of the error, the Header challenge and a JSON body
//     {"error", "error_description", "reason"}, where reason is left out
//     unless it is a non-empty RFC 9110 token.
//
// Headers already set on w by earlier handlers are kept.
func (c Challenge) WriteError(w http.ResponseWriter, err error) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")

	ae := asError(err)
	switch {
	case ae == nil:
		w.WriteHeader(http.StatusInternalServerError)
		return
	case ae.Code == CodeUnavailable:
		h.Set("Retry-After", strconv.Itoa(retryAfterSeconds(ae.RetryAfter())))
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	h.Set("WWW-Authenticate", c.Header(err))
	if ae.MissingCredentials() {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	code, desc := wireError(ae.Code)
	h.Set("Content-Type", "application/json")
	w.WriteHeader(ae.HTTPStatus())
	// The client may have gone away; there is nothing useful to do with a write error.
	_ = json.NewEncoder(w).Encode(errorBody{
		Error:            code,
		ErrorDescription: desc,
		Reason:           wireReason(ae.Reason),
	})
}

// errorBody is the JSON body of an error response.
type errorBody struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	Reason           string `json:"reason,omitempty"`
}

// asError returns the *Error in err's chain, or nil when there is none or the
// one found is a nil pointer.
func asError(err error) *Error {
	var ae *Error
	if !errors.As(err, &ae) {
		return nil
	}
	return ae
}

// wireError maps a Code to the RFC 6750 error value and its fixed description.
// Any Code other than invalid_request and insufficient_scope is sent as
// invalid_token.
func wireError(code Code) (errCode, description string) {
	switch code {
	case CodeInvalidRequest:
		return string(CodeInvalidRequest), descInvalidRequest
	case CodeInsufficientScope:
		return string(CodeInsufficientScope), descInsufficientScope
	case CodeInvalidToken, CodeUnavailable:
		// Listed for the exhaustive linter; callers return before CodeUnavailable gets here.
		fallthrough
	default:
		return string(CodeInvalidToken), descInvalidToken
	}
}

// baseParams returns the realm and resource_metadata parameters, those that
// apply to every challenge.
func (c Challenge) baseParams() []string {
	var params []string
	if c.Realm != "" && !hasControlChar(c.Realm) {
		params = append(params, param("realm", c.Realm))
	}
	if md, ok := resourceMetadataURL(c.ResourceURL); ok {
		params = append(params, param("resource_metadata", md))
	}
	return params
}

// param formats name="value" with the value quote-escaped.
func param(name, value string) string {
	return name + `="` + escapeQuotes(value) + `"`
}

// quoteEscaper escapes backslash and double quote for a quoted-string. It
// replaces in a single pass, so an escaped backslash is never escaped again.
var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// escapeQuotes escapes s for use inside an RFC 9110 §5.6.4 quoted-string.
func escapeQuotes(s string) string {
	return quoteEscaper.Replace(s)
}

// wireReason returns r when it is a non-empty RFC 9110 §5.6.2 token and ""
// otherwise, so a reason can never break out of the quoted-string or the JSON
// body.
func wireReason(r Reason) string {
	s := string(r)
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlnum := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
		if !isAlnum && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b)) {
			return ""
		}
	}
	return s
}

// hasControlChar reports whether s contains a byte below 0x20 or 0x7F.
func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// joinScopes returns the scopes joined by single spaces. ok is false when scopes
// is empty or any entry is not an RFC 6749 §3.3 scope-token.
func joinScopes(scopes []string) (joined string, ok bool) {
	if len(scopes) == 0 {
		return "", false
	}
	for _, s := range scopes {
		if !validScopeToken(s) {
			return "", false
		}
	}
	return strings.Join(scopes, " "), true
}

// validScopeToken reports whether s is an RFC 6749 §3.3 scope-token: one or
// more bytes from %x21 / %x23-5B / %x5D-7E.
func validScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b != 0x21 && (b < 0x23 || b > 0x5b) && (b < 0x5d || b > 0x7e) {
			return false
		}
	}
	return true
}

// resourceMetadataURL derives the RFC 9728 §3.1 metadata URL from a resource
// identifier by inserting the well-known path between the host and the path. A
// path of "/" becomes empty and a query is kept. ok is false when resource is
// empty, unparseable, has a scheme other than http or https, has no host or has
// a fragment.
func resourceMetadataURL(resource string) (string, bool) {
	if resource == "" || strings.Contains(resource, "#") {
		return "", false
	}
	u, err := url.Parse(resource)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" {
		return "", false
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	out := u.Scheme + "://" + u.Host + wellKnownProtectedResource + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, true
}

// retryAfterSeconds converts d to whole seconds, rounded up, with a minimum of 1.
func retryAfterSeconds(d time.Duration) int {
	secs := int(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	return max(secs, 1)
}
