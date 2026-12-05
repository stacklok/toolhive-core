// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testGoodClient  = "good"
	testOtherClient = "other"
	testLeakCanary  = "leak-canary-client"
)

// newClientValidator returns a Validator for a fresh JWKS server whose config
// runs checks, and the key that signs tokens for it.
func newClientValidator(t *testing.T, checks ...Check) (*Validator, func(...mintOption) string) {
	t.Helper()
	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	cfg := js.configFor()
	cfg.Checks = checks
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	return v, func(opts ...mintOption) string {
		return key.mint(t, js.srv.URL, opts...)
	}
}

// requireClientRefusal asserts err is a ReasonCheck *Error that reaches want
// and none of the other client sentinels.
func requireClientRefusal(t *testing.T, err error, want error) {
	t.Helper()
	requireAuthnError(t, err, CodeInvalidToken, ReasonCheck)
	require.ErrorIs(t, err, want)
	for _, other := range []error{ErrNoClient, ErrClientConflict, ErrClientNotAllowed} {
		if other != want {
			assert.NotErrorIs(t, err, other)
		}
	}
}

func TestRequireClientThroughValidate(t *testing.T) {
	t.Parallel()

	rc, err := RequireClient([]string{testGoodClient})
	require.NoError(t, err)
	v, mint := newClientValidator(t, rc)

	tests := []struct {
		name    string
		opts    []mintOption
		want    string
		wantErr error
	}{
		{"client_id allowed", []mintOption{withClaim(clientIDClaim, testGoodClient)}, testGoodClient, nil},
		{"other client", []mintOption{withClaim(clientIDClaim, testOtherClient)}, "", ErrClientNotAllowed},
		{"no client claim", nil, "", ErrNoClient},
		{"cid and client_id disagree",
			[]mintOption{withClaim(clientCIDClaim, testGoodClient), withClaim(clientIDClaim, testOtherClient)},
			"", ErrClientConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := v.Validate(context.Background(), mint(tt.opts...))
			if tt.wantErr != nil {
				requireClientRefusal(t, err, tt.wantErr)
				assert.Contains(t, err.Error(), "check 0 rejected the token")
				return
			}
			require.NoError(t, err)
			// The caller reads the client from the Principal after Validate.
			got, err := rc.ClientID(p.Claims)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRequireClientPerTrust(t *testing.T) {
	t.Parallel()

	const clientA, clientB, trustA, trustB = "client-a", "client-b", "trust-a", "trust-b"
	a, b := newTSIssuer(t), newTSIssuer(t)
	rcA, err := RequireClient([]string{clientA})
	require.NoError(t, err)
	rcB, err := RequireClient([]string{clientB})
	require.NoError(t, err)
	ta := a.trust(trustA)
	ta.Config.Checks = []Check{rcA}
	tb := b.trust(trustB)
	tb.Config.Checks = []Check{rcB}
	s := newSet(t, []Trust{ta, tb})

	tests := []struct {
		name    string
		token   string
		wantID  string // trust that accepts, or names the trust in a refusal
		wantErr error
	}{
		{"a issues client-a", a.mint(t, withClaim(clientIDClaim, clientA)), trustA, nil},
		{"a issues client-b", a.mint(t, withClaim(clientIDClaim, clientB)), trustA, ErrClientNotAllowed},
		{"b issues client-b", b.mint(t, withClaim(clientIDClaim, clientB)), trustB, nil},
		{"b issues client-a", b.mint(t, withClaim(clientIDClaim, clientA)), trustB, ErrClientNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := s.Verify(context.Background(), tt.token)
			if tt.wantErr != nil {
				requireClientRefusal(t, err, tt.wantErr)
				assert.Contains(t, err.Error(), `check 0 of trust "`+tt.wantID+`" rejected the token`)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, p.Trust.ID)
		})
	}
}

func TestRequireClientChallenge(t *testing.T) {
	t.Parallel()

	rc, err := RequireClient([]string{testGoodClient})
	require.NoError(t, err)
	v, mint := newClientValidator(t, rc)

	_, verr := v.Validate(context.Background(), mint(withClaim(clientIDClaim, testLeakCanary)))
	require.Error(t, verr)

	ch := Challenge{Realm: "r"}
	wantHeader := `Bearer realm="r", error="invalid_token", ` +
		`error_description="the access token is not valid", reason="check"`
	assert.Equal(t, wantHeader, ch.Header(verr))

	rec := httptest.NewRecorder()
	ch.WriteError(rec, verr)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, wantHeader, rec.Header().Get(hdrWWWAuthenticate))
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, map[string]string{
		jsonKeyError:            wantErrInvalidToken,
		jsonKeyErrorDescription: wantDescInvalidToken,
		jsonKeyReason:           "check",
	}, body)
	// The token's client value never reaches the wire.
	assert.NotContains(t, rec.Body.String(), testLeakCanary)
	assert.NotContains(t, rec.Header().Get(hdrWWWAuthenticate), testLeakCanary)
}
