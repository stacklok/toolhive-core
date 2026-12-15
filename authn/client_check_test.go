// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testPermitted  = "permitted"
	testIntruder   = "intruder"
	clientAZP      = "azp"
	clientAppID    = "appid"
	clientIDClaim  = "client_id"
	clientCIDClaim = "cid"
)

func TestClientID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		names   []string
		claims  map[string]any
		want    string
		wantErr error
	}{
		{"client_id alone", nil, map[string]any{clientIDClaim: "a"}, "a", nil},
		{"cid alone", nil, map[string]any{clientCIDClaim: "a"}, "a", nil},
		{"empty list uses default", []string{}, map[string]any{clientCIDClaim: "a"}, "a", nil},
		{"both equal", nil, map[string]any{clientIDClaim: "a", clientCIDClaim: "a"}, "a", nil},
		{"both differ", nil, map[string]any{clientIDClaim: "a", clientCIDClaim: "b"}, "", ErrClientConflict},
		{"neither", nil, map[string]any{claimSub: "u"}, "", ErrNoClient},
		{"azp alone with default list", nil, map[string]any{clientAZP: "a"}, "", ErrNoClient},
		{"azp listed", []string{clientAZP}, map[string]any{clientAZP: "a"}, "a", nil},
		{"one entry ignores others", []string{clientCIDClaim}, map[string]any{clientCIDClaim: "a", clientIDClaim: "b"}, "a", nil},
		{"three one different", []string{clientIDClaim, clientCIDClaim, clientAZP},
			map[string]any{clientIDClaim: "a", clientCIDClaim: "a", clientAZP: "b"}, "", ErrClientConflict},
		{"number ignored with good client_id", nil, map[string]any{clientCIDClaim: float64(123), clientIDClaim: "x"}, "x", nil},
		{"empty string ignored", nil, map[string]any{clientCIDClaim: "", clientIDClaim: "x"}, "x", nil},
		{"empty string alone", nil, map[string]any{clientCIDClaim: ""}, "", ErrNoClient},
		{"case differs", nil, map[string]any{clientCIDClaim: "ABC", clientIDClaim: "abc"}, "", ErrClientConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ClientID(tt.claims, tt.names...)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestClientIDInvalidNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		names []string
	}{
		{"empty name", []string{""}},
		{"newline", []string{testControlChar}},
		{"repeat", []string{clientCIDClaim, clientCIDClaim}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ClientID(map[string]any{clientCIDClaim: "a"}, tt.names...)
			require.Error(t, err)
			assert.Empty(t, got)
			assert.NotErrorIs(t, err, ErrNoClient)
			assert.NotErrorIs(t, err, ErrClientConflict)
		})
	}
}

func TestClientErrorText(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 200)
	check, err := RequireClient([]string{"secret-allowed-1", "secret-allowed-2"})
	require.NoError(t, err)

	tests := []struct {
		name        string
		run         func() error
		wantErr     error
		contains    []string
		notContains []string
	}{
		{
			name: "conflict value is truncated",
			run: func() error {
				_, err := ClientID(map[string]any{clientIDClaim: long, clientCIDClaim: "b"})
				return err
			},
			wantErr:     ErrClientConflict,
			contains:    []string{"...(truncated)", `"client_id"`, `"cid"`},
			notContains: []string{long},
		},
		{
			name: "no client names the claims read",
			run: func() error {
				_, err := ClientID(map[string]any{}, clientAZP, clientAppID)
				return err
			},
			wantErr:  ErrNoClient,
			contains: []string{`"azp"`, `"appid"`},
		},
		{
			name: "not allowed quotes the client, not the list",
			run: func() error {
				return check.Check(map[string]any{clientIDClaim: "bad\nclient"}, time.Time{})
			},
			wantErr:     ErrClientNotAllowed,
			contains:    []string{`"bad\nclient"`},
			notContains: []string{"\n", "secret-allowed"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.run()
			require.ErrorIs(t, err, tt.wantErr)
			for _, s := range tt.contains {
				assert.Contains(t, err.Error(), s)
			}
			for _, s := range tt.notContains {
				assert.NotContains(t, err.Error(), s)
			}
		})
	}
}

func TestDefaultClientClaims(t *testing.T) {
	t.Parallel()

	got := DefaultClientClaims()
	assert.Equal(t, []string{clientIDClaim, clientCIDClaim}, got)
	got[0] = "changed"
	assert.Equal(t, []string{clientIDClaim, clientCIDClaim}, DefaultClientClaims())
	// ClientID with the default list is unaffected too.
	id, err := ClientID(map[string]any{clientIDClaim: "a"})
	require.NoError(t, err)
	assert.Equal(t, "a", id)
}

func TestRequireClientConstructorErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		names   []string
		allowed []string
	}{
		{"empty allowed", nil, []string{}},
		{"empty entry", nil, []string{""}},
		{"over-long entry", nil, []string{strings.Repeat("a", maxClientIDLength+1)}},
		{"newline entry", nil, []string{testControlChar}},
		{"repeated entry", nil, []string{"a", "b", "a"}},
		{"repeated claim name", []string{clientCIDClaim, clientCIDClaim}, []string{"a"}},
		{"leading space entry", nil, []string{" my-client"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := RequireClient(tt.allowed, tt.names...)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.Contains(t, err.Error(), "authn: ")
		})
	}

	t.Run("entry at the length limit is accepted", func(t *testing.T) {
		t.Parallel()
		got, err := RequireClient([]string{strings.Repeat("a", maxClientIDLength)})
		require.NoError(t, err)
		assert.NotNil(t, got)
	})
}

func TestRequireClientCopiesInputs(t *testing.T) {
	t.Parallel()

	names := []string{clientCIDClaim}
	allowed := []string{testPermitted}
	check, err := RequireClient(allowed, names...)
	require.NoError(t, err)

	allowed[0] = testIntruder
	names[0] = claimSub

	require.NoError(t, check.Check(map[string]any{clientCIDClaim: testPermitted, claimSub: testIntruder}, time.Time{}))
	require.ErrorIs(t, check.Check(map[string]any{clientCIDClaim: testIntruder, claimSub: testIntruder}, time.Time{}), ErrClientNotAllowed)
	require.ErrorIs(t, check.Check(map[string]any{claimSub: testPermitted}, time.Time{}), ErrNoClient)
}

func TestRequireClientCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		names   []string
		allowed []string
		claims  map[string]any
		wantErr error
	}{
		{"allowed via client_id", nil, []string{"a", "b"}, map[string]any{clientIDClaim: "b"}, nil},
		{"allowed with explicit names", []string{clientAZP}, []string{"a"}, map[string]any{clientAZP: "a"}, nil},
		{"other client", nil, []string{"a"}, map[string]any{clientIDClaim: "x"}, ErrClientNotAllowed},
		{"missing", nil, []string{"a"}, map[string]any{claimSub: "u"}, ErrNoClient},
		{"conflict", nil, []string{"a", "b"}, map[string]any{clientIDClaim: "a", clientCIDClaim: "b"}, ErrClientConflict},
		{"case differs from allowed", nil, []string{"ABC"}, map[string]any{clientIDClaim: "abc"}, ErrClientNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			check, err := RequireClient(tt.allowed, tt.names...)
			require.NoError(t, err)
			err = check.Check(tt.claims, time.Time{})
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			for _, other := range []error{ErrNoClient, ErrClientConflict, ErrClientNotAllowed} {
				if other != tt.wantErr {
					assert.NotErrorIs(t, err, other)
				}
			}
		})
	}
}

func TestClientCheckNilAndZeroValue(t *testing.T) {
	t.Parallel()

	claims := map[string]any{clientIDClaim: "a"}

	t.Run("nil receiver does not panic and refuses", func(t *testing.T) {
		t.Parallel()
		var c *ClientCheck
		require.Error(t, c.Check(claims, time.Time{}))
		id, err := c.ClientID(claims)
		require.Error(t, err)
		assert.Empty(t, id)
	})

	t.Run("nil pointer in a Check interface refuses", func(t *testing.T) {
		t.Parallel()
		rc, _ := RequireClient(nil) // error ignored on purpose
		var chk Check = rc
		assert.Error(t, chk.Check(claims, time.Time{}))
	})

	t.Run("zero value refuses every token", func(t *testing.T) {
		t.Parallel()
		var c ClientCheck
		require.ErrorIs(t, c.Check(claims, time.Time{}), ErrNoClient)
	})
}

func TestClientCheckClientIDUsesCheckClaims(t *testing.T) {
	t.Parallel()

	rc, err := RequireClient([]string{"a"}, clientAZP)
	require.NoError(t, err)

	// client_id is ignored: the check and ClientID read azp only.
	claims := map[string]any{clientAZP: "a", clientIDClaim: "other"}
	require.NoError(t, rc.Check(claims, time.Time{}))
	id, err := rc.ClientID(claims)
	require.NoError(t, err)
	assert.Equal(t, "a", id)
}

func TestRequireClientChecksAreANDed(t *testing.T) {
	t.Parallel()

	a, err := RequireClient([]string{"a"})
	require.NoError(t, err)
	b, err := RequireClient([]string{"b"})
	require.NoError(t, err)
	v, mint := newClientValidator(t, a, b)

	for _, client := range []string{"a", "b"} {
		_, err := v.Validate(context.Background(), mint(withClaim(clientIDClaim, client)))
		requireClientRefusal(t, err, ErrClientNotAllowed)
	}
}
