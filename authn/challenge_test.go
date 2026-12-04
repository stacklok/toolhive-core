// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	chRealm       = "https://auth.example.com/realms/mcp"
	chResource    = "https://mcp.example.com/mcp"
	chMetadataURL = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
	chWellKnown   = "https://mcp.example.com/.well-known/oauth-protected-resource"

	testScopeOpenID         = "openid"
	testBearerOnly          = "Bearer"
	testInvalidTokenHeader  = `Bearer error="invalid_token", error_description="the access token is not valid", reason="expired"`
	testControlChar         = "a\nb"
	jsonKeyError            = "error"
	hdrContentType          = "Content-Type"
	hdrWWWAuthenticate      = "WWW-Authenticate"
	testScopeProfile        = "profile"
	testScopeToolsCall      = "tools:call"
	jsonKeyErrorDescription = "error_description"
	jsonKeyReason           = "reason"

	// Expected wire values, spelled out so they do not depend on the
	// implementation's own constants.
	wantErrInvalidToken     = "invalid_token"
	wantDescInvalidToken    = "the access token is not valid"
	invalidTokenNoReasonHdr = `Bearer realm="r", scope="openid", error="invalid_token", ` +
		`error_description="the access token is not valid"`
)

func chGoldenChallenge() Challenge {
	return Challenge{Realm: chRealm, ResourceURL: chResource, Scopes: []string{testScopeOpenID, testScopeProfile}}
}

func chInvalidTokenErr() error {
	return &Error{Code: CodeInvalidToken, Reason: ReasonExpired}
}

func chInsufficientScopeErr() error {
	return Principal{Scopes: []string{testScopeOpenID}}.RequireScopes(testScopeToolsCall, "files:read")
}

func chMissingCredsErr(t *testing.T) error {
	t.Helper()
	_, err := ParseBearer("")
	require.Error(t, err)
	return err
}

func TestChallengeHeaderGolden(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		challenge Challenge
		err       error
		want      string
		// toolhive is the header ToolHive's incoming validator builds, up to
		// and including error="...". Empty when ToolHive differs on purpose.
		toolhive string
		// toolhiveExtends is ToolHive's header when it carries more than the
		// golden one: the golden header must be a prefix of it.
		toolhiveExtends string
	}{
		{
			name:      "G1 invalid token with metadata",
			challenge: chGoldenChallenge(),
			err:       chInvalidTokenErr(),
			want: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="openid profile", error="invalid_token", ` +
				`error_description="the access token is not valid", reason="expired"`,
			// ToolHive pkg/auth/token.go, BearerChallenge.header (as used by
			// TokenValidator.buildWWWAuthenticate). The G1/G2 prefixes are what
			// ToolHive's incoming validator sends for invalid_token. The G3/G4
			// prefixes apply the same BearerChallenge.header rules with scope set
			// to the required scopes, because ToolHive's validator has no
			// insufficient_scope path. ToolHive's vMCP scope challenge uses a
			// different parameter order, which carries no meaning (RFC 9110
			// §11.2). For a missing token ToolHive also sends error="invalid_request"
			// and an error_description; G5 is ToolHive's header without them.
			toolhive: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="openid profile", error="invalid_token"`,
		},
		{
			name:      "G2 invalid token without resource URL",
			challenge: Challenge{Realm: chRealm, Scopes: []string{testScopeOpenID, testScopeProfile}},
			err:       chInvalidTokenErr(),
			want: `Bearer realm="https://auth.example.com/realms/mcp", scope="openid profile", ` +
				`error="invalid_token", error_description="the access token is not valid", reason="expired"`,
			toolhive: `Bearer realm="https://auth.example.com/realms/mcp", scope="openid profile", ` +
				`error="invalid_token"`,
		},
		{
			name:      "G3 insufficient scope with metadata",
			challenge: chGoldenChallenge(),
			err:       chInsufficientScopeErr(),
			want: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="tools:call files:read", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
			toolhive: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="tools:call files:read", error="insufficient_scope"`,
		},
		{
			name:      "G4 insufficient scope without resource URL",
			challenge: Challenge{Realm: chRealm, Scopes: []string{testScopeOpenID, testScopeProfile}},
			err:       chInsufficientScopeErr(),
			want: `Bearer realm="https://auth.example.com/realms/mcp", scope="tools:call files:read", ` +
				`error="insufficient_scope", error_description="the access token lacks a required scope", reason="scope"`,
			toolhive: `Bearer realm="https://auth.example.com/realms/mcp", scope="tools:call files:read", ` +
				`error="insufficient_scope"`,
		},
		{
			// The configured scope is sent, as the MCP authorization specification
			// asks; error and error_description are not (RFC 6750 §3.1).
			name:      "G5 missing credentials",
			challenge: chGoldenChallenge(),
			err:       chMissingCredsErr(t),
			want: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="openid profile"`,
			// ToolHive's header for a missing token starts with G5 and goes on
			// with error="invalid_request".
			toolhiveExtends: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
				`scope="openid profile", error="invalid_request"`,
		},
		{
			name:      "G5 missing credentials without configured scopes",
			challenge: Challenge{Realm: chRealm, ResourceURL: chGoldenChallenge().ResourceURL},
			err:       chMissingCredsErr(t),
			want: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`,
		},
		{
			name: "G5 missing credentials with an invalid scope drops scope",
			challenge: Challenge{
				Realm: chRealm, ResourceURL: chGoldenChallenge().ResourceURL,
				Scopes: []string{testScopeOpenID, "bad scope"},
			},
			err: chMissingCredsErr(t),
			want: `Bearer realm="https://auth.example.com/realms/mcp", ` +
				`resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`,
		},
		{
			name:      "G6 missing credentials zero challenge",
			challenge: Challenge{},
			err:       chMissingCredsErr(t),
			want:      testBearerOnly,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tc.challenge.Header(tc.err)
			assert.Equal(t, tc.want, got)
			if tc.toolhiveExtends != "" {
				assert.True(t, strings.HasPrefix(tc.toolhiveExtends, got),
					"ToolHive's %q does not start with header %q", tc.toolhiveExtends, got)
			}
			if tc.toolhive != "" {
				assert.True(t, strings.HasPrefix(got, tc.toolhive),
					"header %q does not start with ToolHive's %q", got, tc.toolhive)
			}
		})
	}
}

func TestChallengeHeaderEscaping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		challenge Challenge
		want      string
	}{
		{
			name:      "quote and backslash in realm",
			challenge: Challenge{Realm: `a"b\c`},
			want:      `Bearer realm="a\"b\\c", error="invalid_token", error_description="the access token is not valid", reason="expired"`,
		},
		{
			name:      "backslash is escaped before quote",
			challenge: Challenge{Realm: `\"`},
			want:      `Bearer realm="\\\"", error="invalid_token", error_description="the access token is not valid", reason="expired"`,
		},
		{
			name:      "quote and backslash in resource path and query",
			challenge: Challenge{ResourceURL: `https://h.example/a%22b/c?q=x"y\z`},
			want: `Bearer resource_metadata="https://h.example/.well-known/oauth-protected-resource/a%22b/c?q=x\"y\\z", ` +
				`error="invalid_token", error_description="the access token is not valid", reason="expired"`,
		},
		{
			name:      "control character in realm drops realm",
			challenge: Challenge{Realm: "a\r\nb"},
			want:      testInvalidTokenHeader,
		},
		{
			name:      "DEL in realm drops realm",
			challenge: Challenge{Realm: "a\x7fb"},
			want:      testInvalidTokenHeader,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, tc.challenge.Header(chInvalidTokenErr()))
		})
	}
}

func TestChallengeHeaderScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		scopes []string
		want   string // expected scope parameter, "" when left out
	}{
		{name: "valid", scopes: []string{testScopeOpenID, "a:b", "c.d"}, want: `scope="openid a:b c.d", `},
		{name: "nil scopes", scopes: nil},
		{name: "empty slice", scopes: []string{}},
		{name: "contains space", scopes: []string{testScopeOpenID, "bad scope"}},
		{name: "contains quote", scopes: []string{`bad"scope`}},
		{name: "contains backslash", scopes: []string{`bad\scope`}},
		{name: "empty string entry", scopes: []string{testScopeOpenID, ""}},
		{name: "non-ascii", scopes: []string{testScopeOpenID, "scöpe"}},
		{name: "control char", scopes: []string{testControlChar}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Challenge{Scopes: tc.scopes}.Header(chInvalidTokenErr())
			want := "Bearer " + tc.want +
				`error="invalid_token", error_description="the access token is not valid", reason="expired"`
			assert.Equal(t, want, got)
		})
	}
}

func TestChallengeHeaderResourceURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		url  string
		want string // expected resource_metadata value, "" when left out
	}{
		{name: "path", url: chResource, want: chMetadataURL},
		{name: "root path has no trailing slash", url: "https://mcp.example.com/", want: chWellKnown},
		{name: "no path", url: "https://mcp.example.com", want: chWellKnown},
		{name: "query kept", url: "https://mcp.example.com/mcp?tenant=a", want: chMetadataURL + "?tenant=a"},
		{name: "root path with query", url: "https://mcp.example.com/?tenant=a", want: chWellKnown + "?tenant=a"},
		{name: "port kept", url: "https://mcp.example.com:8443/mcp", want: "https://mcp.example.com:8443/.well-known/oauth-protected-resource/mcp"},
		{name: "userinfo stripped", url: "https://user:pass@mcp.example.com/mcp", want: chMetadataURL},
		{name: "empty url", url: ""},
		{name: "relative", url: "/mcp"},
		{name: "no scheme", url: "mcp.example.com/mcp"},
		{name: "no host", url: "https:///mcp"},
		{name: "fragment", url: "https://mcp.example.com/mcp#frag"},
		{name: "empty fragment", url: "https://mcp.example.com/mcp#"},
		{name: "unparseable", url: "http://[::1"},
		{name: "javascript scheme", url: "javascript://x/y"},
		{name: "ftp scheme", url: "ftp://h/p"},
		{name: "http localhost", url: "http://localhost:8080/mcp", want: "http://localhost:8080/.well-known/oauth-protected-resource/mcp"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Challenge{ResourceURL: tc.url}.Header(chInvalidTokenErr())
			want := testInvalidTokenHeader
			if tc.want != "" {
				want = `Bearer resource_metadata="` + tc.want + `", ` + strings.TrimPrefix(want, "Bearer ")
			}
			assert.Equal(t, want, got)
		})
	}
}

func TestChallengeHeaderCodes(t *testing.T) {
	t.Parallel()

	const tail = `, error_description="the access token is not valid"`
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "invalid request",
			err:  &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed},
			want: `Bearer error="invalid_request", error_description="the request is malformed", reason="malformed"`,
		},
		{
			name: "reason omitted when empty",
			err:  &Error{Code: CodeInvalidToken},
			want: `Bearer error="invalid_token"` + tail,
		},
		{
			name: "unknown code is invalid_token",
			err:  &Error{Code: Code("bogus"), Reason: ReasonSignature},
			want: `Bearer error="invalid_token"` + tail + `, reason="signature"`,
		},
		{
			name: "unsupported scheme is missing credentials",
			err:  &Error{Code: CodeInvalidRequest, Reason: ReasonUnsupportedScheme},
			want: testBearerOnly,
		},
		{
			name: "missing header is missing credentials",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonMissingHeader},
			want: testBearerOnly,
		},
		{
			name: "wrapped error is found",
			err:  fmt.Errorf("ctx: %w", &Error{Code: CodeInvalidToken, Reason: ReasonExpired}),
			want: `Bearer error="invalid_token"` + tail + `, reason="expired"`,
		},
		{
			name: "unavailable has no challenge",
			err:  &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable},
			want: "",
		},
		{
			name: "wrapped unavailable has no challenge",
			err:  fmt.Errorf("ctx: %w", &Error{Code: CodeUnavailable}),
			want: "",
		},
		{name: "non-authn error", err: errors.New("boom"), want: ""},
		{name: "nil error", err: nil, want: ""},
		{name: "typed nil", err: (*Error)(nil), want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, Challenge{}.Header(tc.err))
		})
	}
}

func TestChallengeWriteError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		err          error
		status       int
		wantHeader   string
		wantRetry    string
		wantBody     map[string]string // nil means no body
		wantNoHeader []string
	}{
		{
			name:       "400 invalid request",
			err:        &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed},
			status:     http.StatusBadRequest,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_request", error_description="the request is malformed", reason="malformed"`,
			wantBody: map[string]string{
				jsonKeyError: "invalid_request", jsonKeyErrorDescription: "the request is malformed", jsonKeyReason: "malformed",
			},
		},
		{
			name:       "401 invalid token",
			err:        chInvalidTokenErr(),
			status:     http.StatusUnauthorized,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_token", error_description="the access token is not valid", reason="expired"`,
			wantBody: map[string]string{
				jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken, jsonKeyReason: "expired",
			},
		},
		{
			name:       "403 insufficient scope",
			err:        chInsufficientScopeErr(),
			status:     http.StatusForbidden,
			wantHeader: `Bearer realm="r", scope="tools:call files:read", error="insufficient_scope", error_description="the access token lacks a required scope", reason="scope"`,
			wantBody: map[string]string{
				jsonKeyError: "insufficient_scope", jsonKeyErrorDescription: "the access token lacks a required scope", jsonKeyReason: "scope",
			},
		},
		{
			name:       "401 missing credentials has no body",
			err:        chMissingCredsErr(t),
			status:     http.StatusUnauthorized,
			wantHeader: `Bearer realm="r", scope="openid"`,
			// ParseBearer("") is CodeInvalidRequest but must still answer 401.
			wantNoHeader: []string{hdrContentType, "Retry-After"},
		},
		{
			name:         "503 default retry-after",
			err:          &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable},
			status:       http.StatusServiceUnavailable,
			wantRetry:    "5",
			wantNoHeader: []string{hdrWWWAuthenticate, hdrContentType},
		},
		{
			name:         "503 retry-after rounds up",
			err:          &Error{Code: CodeUnavailable, retryAfter: 1500 * time.Millisecond},
			status:       http.StatusServiceUnavailable,
			wantRetry:    "2",
			wantNoHeader: []string{hdrWWWAuthenticate, hdrContentType},
		},
		{
			name:         "503 retry-after whole seconds",
			err:          &Error{Code: CodeUnavailable, retryAfter: 30 * time.Second},
			status:       http.StatusServiceUnavailable,
			wantRetry:    "30",
			wantNoHeader: []string{hdrWWWAuthenticate},
		},
		{
			name:         "503 tiny retry-after is at least 1",
			err:          &Error{Code: CodeUnavailable, retryAfter: time.Millisecond},
			status:       http.StatusServiceUnavailable,
			wantRetry:    "1",
			wantNoHeader: []string{hdrWWWAuthenticate},
		},
		{
			name:         "500 plain error",
			err:          errors.New("boom"),
			status:       http.StatusInternalServerError,
			wantNoHeader: []string{hdrWWWAuthenticate, hdrContentType, "Retry-After"},
		},
		{
			name:         "500 nil error",
			err:          nil,
			status:       http.StatusInternalServerError,
			wantNoHeader: []string{hdrWWWAuthenticate, hdrContentType},
		},
		{
			name:         "500 typed nil",
			err:          (*Error)(nil),
			status:       http.StatusInternalServerError,
			wantNoHeader: []string{hdrWWWAuthenticate, hdrContentType},
		},
		{
			name:       "unknown code answered as invalid_token",
			err:        &Error{Code: Code("bogus"), Reason: ReasonSignature},
			status:     http.StatusUnauthorized,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_token", error_description="the access token is not valid", reason="signature"`,
			wantBody: map[string]string{
				jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken, jsonKeyReason: "signature",
			},
		},
		{
			name:       "wrapped error is found",
			err:        fmt.Errorf("ctx: %w", chInvalidTokenErr()),
			status:     http.StatusUnauthorized,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_token", error_description="the access token is not valid", reason="expired"`,
			wantBody: map[string]string{
				jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken, jsonKeyReason: "expired",
			},
		},
		{
			name:       "snake_case reason is sent",
			err:        &Error{Code: CodeInvalidToken, Reason: Reason("token_expired")},
			status:     http.StatusUnauthorized,
			wantHeader: invalidTokenNoReasonHdr + `, reason="token_expired"`,
			wantBody: map[string]string{
				jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken, jsonKeyReason: "token_expired",
			},
		},
		{
			name:       "snake_case reason on 400 is sent",
			err:        &Error{Code: CodeInvalidRequest, Reason: Reason("single_entry_required")},
			status:     http.StatusBadRequest,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_request", error_description="the request is malformed", reason="single_entry_required"`,
			wantBody: map[string]string{
				jsonKeyError: "invalid_request", jsonKeyErrorDescription: "the request is malformed", jsonKeyReason: "single_entry_required",
			},
		},
		{
			name:       "reason with CRLF and NUL is dropped",
			err:        &Error{Code: CodeInvalidToken, Reason: Reason("x\r\nSet-Cookie: a=b\x00")},
			status:     http.StatusUnauthorized,
			wantHeader: invalidTokenNoReasonHdr,
			wantBody:   map[string]string{jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken},
		},
		{
			name:       "reason with quote is dropped",
			err:        &Error{Code: CodeInvalidToken, Reason: Reason(`a"b`)},
			status:     http.StatusUnauthorized,
			wantHeader: invalidTokenNoReasonHdr,
			wantBody:   map[string]string{jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken},
		},
		{
			name:       "reason with space is dropped",
			err:        &Error{Code: CodeInvalidToken, Reason: Reason("has space")},
			status:     http.StatusUnauthorized,
			wantHeader: invalidTokenNoReasonHdr,
			wantBody:   map[string]string{jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken},
		},
		{
			name:       "empty reason is omitted from body",
			err:        &Error{Code: CodeInvalidToken},
			status:     http.StatusUnauthorized,
			wantHeader: `Bearer realm="r", scope="openid", error="invalid_token", error_description="the access token is not valid"`,
			wantBody: map[string]string{
				jsonKeyError: wantErrInvalidToken, jsonKeyErrorDescription: wantDescInvalidToken,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			Challenge{Realm: "r", Scopes: []string{testScopeOpenID}}.WriteError(rec, tc.err)

			assert.Equal(t, tc.status, rec.Code)
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			if tc.wantHeader != "" {
				assert.Equal(t, tc.wantHeader, rec.Header().Get(hdrWWWAuthenticate))
			}
			assert.Equal(t, tc.wantRetry, rec.Header().Get("Retry-After"))
			for _, h := range tc.wantNoHeader {
				_, present := rec.Header()[h]
				assert.False(t, present, "header %s should not be set", h)
			}

			if tc.wantBody == nil {
				assert.Empty(t, rec.Body.String())
				return
			}
			assert.Equal(t, "application/json", rec.Header().Get(hdrContentType))
			var got map[string]string
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			assert.Equal(t, tc.wantBody, got)
		})
	}
}

func TestChallengeDoesNotLeakWrappedDetail(t *testing.T) {
	t.Parallel()

	attacker := "evil\" , error=\"x\r\nSet-Cookie: a=b"
	tests := []struct {
		name   string
		detail string
		// fragments must appear in neither the header nor the body.
		fragments []string
	}{
		{
			name:      "timing detail",
			detail:    "token is expired by 1m3s",
			fragments: []string{"token is expired by 1m3s", "expired by", "1m3s", "token is expired"},
		},
		{
			name:      "attacker string",
			detail:    attacker,
			fragments: []string{attacker, "evil", "Set-Cookie", "a=b", "error=\"x", "\r\n"},
		},
	}
	codes := []Code{CodeInvalidRequest, CodeInvalidToken, CodeInsufficientScope, CodeUnavailable}
	for _, tc := range tests {
		for _, code := range codes {
			t.Run(tc.name+"/"+string(code), func(t *testing.T) {
				t.Parallel()
				err := &Error{Code: code, Reason: ReasonSignature, err: errors.New(tc.detail)}
				c := Challenge{Realm: "r", ResourceURL: chResource, Scopes: []string{testScopeOpenID}}

				header := c.Header(err)
				rec := httptest.NewRecorder()
				c.WriteError(rec, err)

				all := header + "\n" + rec.Body.String()
				for k, v := range rec.Header() {
					all += "\n" + k + ": " + strings.Join(v, ",")
				}
				for _, f := range tc.fragments {
					assert.NotContains(t, all, f)
				}
				assert.NotContains(t, header, "\n")
				assert.NotContains(t, header, "\r")
			})
		}
	}
}
