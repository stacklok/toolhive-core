// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPossiblyOpaque(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "non-*Error error",
			err:  errors.New("boom"),
			want: false,
		},
		{
			name: "wrapped *Error traversed via errors.As",
			err: fmt.Errorf("wrapped: %w", &Error{
				Code: CodeInvalidToken, Reason: ReasonMalformed,
			}),
			want: true,
		},
		{
			name: "Validate malformed token is possibly opaque",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonMalformed},
			want: true,
		},
		{
			name: "ParseBearer malformed header is not possibly opaque",
			err:  &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed},
			want: false,
		},
		{
			name: "invalid claims parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonInvalidClaims},
			want: false,
		},
		{
			name: "unsupported alg parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonUnsupportedAlg},
			want: false,
		},
		{
			name: "signature failure parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonSignature},
			want: false,
		},
		{
			name: "expired token parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonExpired},
			want: false,
		},
		{
			name: "issuer mismatch parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonIssuer},
			want: false,
		},
		{
			name: "audience mismatch parsed as a JWT",
			err:  &Error{Code: CodeInvalidToken, Reason: ReasonAudience},
			want: false,
		},
		{
			name: "JWT that fails strict JSON decoding is not possibly opaque",
			err: &Error{
				Code: CodeInvalidToken, Reason: ReasonMalformed, notOpaque: true,
			},
			want: false,
		},
		{
			name: "wrapped JWT that fails strict JSON decoding is not possibly opaque",
			err: fmt.Errorf("x: %w", &Error{
				Code: CodeInvalidToken, Reason: ReasonMalformed, notOpaque: true,
			}),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, PossiblyOpaque(tt.err))
		})
	}
}

func TestCodeHTTPStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		code Code
		want int
	}{
		{CodeInvalidRequest, http.StatusBadRequest},
		{CodeInvalidToken, http.StatusUnauthorized},
		{CodeInsufficientScope, http.StatusForbidden},
		{CodeUnavailable, http.StatusServiceUnavailable},
		{Code("other"), http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(string(tt.code), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.code.HTTPStatus())
		})
	}
}

func TestErrorRetryAfterAndScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        *Error
		wantRetry  time.Duration
		wantScopes []string
	}{
		{"nil", nil, 0, nil},
		{"unavailable default", &Error{Code: CodeUnavailable}, defaultRetryAfter, nil},
		{"unavailable explicit", &Error{Code: CodeUnavailable, retryAfter: time.Minute}, time.Minute, nil},
		{"retry ignored for other codes", &Error{Code: CodeInvalidToken, retryAfter: time.Minute}, 0, nil},
		{"scopes", &Error{Code: CodeInsufficientScope, scopes: []string{"a", "b"}}, 0, []string{"a", "b"}},
		{"scopes ignored for other codes", &Error{Code: CodeInvalidToken, scopes: []string{"a"}}, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.wantRetry, tt.err.RetryAfter())
			assert.Equal(t, tt.wantScopes, tt.err.RequiredScopes())
		})
	}
}

func TestErrorMissingCredentialsAndHTTPStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		err         *Error
		wantMissing bool
		wantStatus  int
	}{
		{"missing header", &Error{Code: CodeInvalidRequest, Reason: ReasonMissingHeader}, true, http.StatusUnauthorized},
		{"unsupported scheme", &Error{Code: CodeInvalidRequest, Reason: ReasonUnsupportedScheme}, true, http.StatusUnauthorized},
		{"malformed header", &Error{Code: CodeInvalidRequest, Reason: ReasonMalformed}, false, http.StatusBadRequest},
		{"invalid token", &Error{Code: CodeInvalidToken, Reason: ReasonSignature}, false, http.StatusUnauthorized},
		{"insufficient scope", &Error{Code: CodeInsufficientScope, Reason: ReasonScope}, false, http.StatusForbidden},
		{"unavailable", &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable}, false, http.StatusServiceUnavailable},
		{"nil", nil, false, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.wantMissing, tt.err.MissingCredentials())
			assert.Equal(t, tt.wantStatus, tt.err.HTTPStatus())
		})
	}
}

func TestInsufficientScopeError(t *testing.T) {
	t.Parallel()

	ch := Challenge{Realm: "r", Scopes: []string{testScopeOpenID}}

	tests := []struct {
		name       string
		scopes     []string
		wantScopes []string
		wantHeader string
	}{
		{
			name:       "single scope",
			scopes:     []string{testScopeToolsCall},
			wantScopes: []string{testScopeToolsCall},
			wantHeader: `Bearer realm="r", scope="tools:call", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
		},
		{
			name:       "multiple scopes",
			scopes:     []string{testScopeToolsCall, "files:read"},
			wantScopes: []string{testScopeToolsCall, "files:read"},
			wantHeader: `Bearer realm="r", scope="tools:call files:read", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
		},
		{
			name:       "no scopes",
			scopes:     nil,
			wantScopes: nil,
			wantHeader: `Bearer realm="r", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
		},
		{
			name:       "empty slice normalized to nil",
			scopes:     []string{},
			wantScopes: nil,
			wantHeader: `Bearer realm="r", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
		},
		{
			name:       "invalid scope token omitted from challenge",
			scopes:     []string{testScopeToolsCall, "invalid scope"},
			wantScopes: []string{testScopeToolsCall, "invalid scope"},
			wantHeader: `Bearer realm="r", error="insufficient_scope", ` +
				`error_description="the access token lacks a required scope", reason="scope"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			input := slices.Clone(tt.scopes)
			err := InsufficientScopeError(input...)
			require.NotNil(t, err)
			if len(input) > 0 {
				input[0] = testChanged
			}

			assert.Equal(t, CodeInsufficientScope, err.Code)
			assert.Equal(t, ReasonScope, err.Reason)
			assert.Equal(t, http.StatusForbidden, err.HTTPStatus())
			assert.False(t, err.MissingCredentials())
			assert.False(t, PossiblyOpaque(err))
			assert.Zero(t, err.RetryAfter())
			assert.Equal(t, tt.wantScopes, err.RequiredScopes())

			if got := err.RequiredScopes(); len(got) > 0 {
				got[0] = testChanged
				assert.Equal(t, tt.wantScopes, err.RequiredScopes())
			}

			assert.Equal(t, tt.wantHeader, ch.Header(err))

			rec := httptest.NewRecorder()
			ch.WriteError(rec, err)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.Equal(t, tt.wantHeader, rec.Header().Get("WWW-Authenticate"))
		})
	}

	t.Run("log output escapes control characters", func(t *testing.T) {
		t.Parallel()
		err := InsufficientScopeError("bad\r\nscope")
		assert.NotContains(t, err.Error(), "\r")
		assert.NotContains(t, err.Error(), "\n")
	})
}
