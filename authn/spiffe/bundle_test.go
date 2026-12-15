// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/authn"
)

func TestStaticBundle(t *testing.T) {
	t.Parallel()

	certA, certB := &x509.Certificate{Version: 1}, &x509.Certificate{Version: 2}
	keyA := authn.PublicKey{KeyID: "key-a", Alg: "RS256", Key: &rsa.PublicKey{E: 65537}}
	keyB := authn.PublicKey{KeyID: "key-b", Key: &rsa.PublicKey{E: 3}}
	for _, tt := range []struct {
		name      string
		input     Bundle
		wantCerts []*x509.Certificate
		wantKeys  []authn.PublicKey
	}{
		{name: "empty bundle"},
		{
			name: "filters invalid entries in input order",
			input: Bundle{
				X509Authorities: []*x509.Certificate{nil, certA, nil, certB},
				JWTAuthorities: []authn.PublicKey{
					{Key: keyA.Key}, keyA, {KeyID: "nil"},
					{KeyID: "nil-pointer", Key: (*rsa.PublicKey)(nil)},
					{KeyID: "nil-slice", Key: ed25519.PublicKey(nil)}, keyB,
				},
			},
			wantCerts: []*x509.Certificate{certA, certB},
			wantKeys:  []authn.PublicKey{keyA, keyB},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := StaticBundle(tt.input)
			if len(tt.input.X509Authorities) > 0 {
				require.Nil(t, tt.input.X509Authorities[0], "constructor must not filter in place")
				require.Empty(t, tt.input.JWTAuthorities[0].KeyID)
			}
			clear(tt.input.X509Authorities)
			clear(tt.input.JWTAuthorities)

			for i := range 8 {
				t.Run(fmt.Sprintf("reader-%d", i), func(t *testing.T) {
					t.Parallel()
					got, err := source.Bundle(t.Context())
					require.NoError(t, err)
					require.Equal(t, tt.wantCerts, got.X509Authorities)
					require.Equal(t, tt.wantKeys, got.JWTAuthorities)
					if len(got.X509Authorities) > 0 {
						require.Same(t, certA, got.X509Authorities[0], "certificate pointees are shared")
						require.Same(t, keyA.Key, got.JWTAuthorities[0].Key, "key pointees are shared")
					}
					clear(got.X509Authorities)
					clear(got.JWTAuthorities)
				})
			}
		})
	}
}

func TestUnavailableBundleSource(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
	}{
		{name: "default"},
		{name: "preserves supplied error", err: fmt.Errorf("snapshot expired: %w", ErrBundleStale)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := UnavailableBundleSource(tt.err)
			for range 2 {
				got, err := source.Bundle(t.Context())
				require.Error(t, err)
				require.Equal(t, Bundle{}, got)
				if tt.err != nil {
					require.Same(t, tt.err, err)
					require.ErrorIs(t, err, ErrBundleStale)
				}
			}
		})
	}
}
