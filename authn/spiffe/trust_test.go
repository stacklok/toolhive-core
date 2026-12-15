// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type statelessSource struct{}

func (statelessSource) Bundle(context.Context) (Bundle, error) {
	panic("trust validation must not load bundles")
}

type mapSource map[string]Bundle

func (m mapSource) Bundle(context.Context) (Bundle, error) { return m[testDomain], nil }

type funcSource func(context.Context) (Bundle, error)

func (f funcSource) Bundle(ctx context.Context) (Bundle, error) { return f(ctx) }

func TestValidateTrusts(t *testing.T) {
	t.Parallel()

	const (
		missingSource = "requires a bundle source"
		invalidID     = "invalid ID"
	)
	source := statelessSource{}
	base := Trust{TrustDomain: testDomain, Source: source}
	second := "other.example.org"
	longID := strings.Repeat("é", 128)
	for _, tt := range []struct {
		name   string
		trusts []Trust
		ids    map[string]string
		want   string
	}{
		{
			name:   "default and explicit IDs",
			trusts: []Trust{base, {TrustDomain: second, ID: longID, Source: source}},
			ids:    map[string]string{testDomain: testDomain, second: longID},
		},
		{
			name:   "callable zero map receiver",
			trusts: []Trust{{TrustDomain: testDomain, Source: mapSource(nil)}},
			ids:    map[string]string{testDomain: testDomain},
		},
		{
			name:   "non-nil function receiver",
			trusts: []Trust{{TrustDomain: testDomain, Source: funcSource(source.Bundle)}},
			ids:    map[string]string{testDomain: testDomain},
		},
		{name: "no trusts", want: "at least one trust"},
		{name: "invalid domain", trusts: []Trust{{TrustDomain: idPrefix + testDomain, Source: source}}, want: "invalid trust domain"},
		{name: "duplicate domain", trusts: []Trust{base, {TrustDomain: testDomain, ID: "distinct", Source: source}}, want: "duplicate trust domain"},
		{name: "nil source", trusts: []Trust{{TrustDomain: testDomain}}, want: missingSource},
		{name: "typed nil pointer source", trusts: []Trust{{TrustDomain: testDomain, Source: (*statelessSource)(nil)}}, want: missingSource},
		{name: "typed nil function source", trusts: []Trust{{TrustDomain: testDomain, Source: funcSource(nil)}}, want: missingSource},
		{
			name:   "duplicate explicit ID",
			trusts: []Trust{{TrustDomain: testDomain, ID: "shared", Source: source}, {TrustDomain: second, ID: "shared", Source: source}},
			want:   "duplicate trust ID",
		},
		{
			name:   "duplicate defaulted ID",
			trusts: []Trust{{TrustDomain: second, ID: testDomain, Source: source}, base},
			want:   "duplicate trust ID",
		},
		{name: "ID too long in bytes", trusts: []Trust{{TrustDomain: testDomain, ID: longID + "a", Source: source}}, want: invalidID},
		{name: "ASCII control in ID", trusts: []Trust{{TrustDomain: testDomain, ID: "bad\r\nid", Source: source}}, want: invalidID},
		{name: "Unicode control in ID", trusts: []Trust{{TrustDomain: testDomain, ID: "bad\u0085id", Source: source}}, want: invalidID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := validateTrusts(tt.trusts)
			if tt.want != "" {
				require.ErrorContains(t, err, tt.want)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, len(tt.ids))
			for td, id := range tt.ids {
				require.Contains(t, got, td)
				require.Equal(t, id, got[td].ID)
				require.Equal(t, td, got[td].TrustDomain)
			}
		})
	}
}

func TestValidateTrustsOwnership(t *testing.T) {
	t.Parallel()

	tag := new(string)
	notAfter := time.Unix(123, 0).UTC()
	source := &statelessSource{}
	input := []Trust{{TrustDomain: testDomain, Source: source, Audiences: []string{"app"}, NotAfter: notAfter, Tag: tag}}
	routes, err := validateTrusts(input)
	require.NoError(t, err)
	require.Empty(t, input[0].ID)
	input[0].Audiences[0] = "replaced"
	input[0] = Trust{}

	trust := routes[testDomain]
	require.Equal(t, testDomain, trust.ID)
	require.Equal(t, []string{"app"}, trust.Audiences)
	require.Equal(t, notAfter, trust.NotAfter)
	require.Same(t, source, trust.Source)
	require.Same(t, tag, trust.Tag)
}

func TestNewVerifierConfig(t *testing.T) {
	t.Parallel()

	fixed := time.Unix(123, 0).UTC()
	clock := WithClock(func() time.Time { return fixed })
	for _, tt := range []struct {
		name string
		opts []VerifierOption
		want string
	}{
		{name: "default"},
		{name: "override", opts: []VerifierOption{WithClock(time.Now), clock}},
		{name: "nil option", opts: []VerifierOption{nil}, want: "option 0 is nil"},
		{name: "nil clock", opts: []VerifierOption{WithClock(nil)}, want: "clock must not be nil"},
		{name: "nil clock before valid clock", opts: []VerifierOption{WithClock(nil), clock}, want: "clock must not be nil"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := time.Now()
			cfg, err := newVerifierConfig(tt.opts...)
			if tt.want != "" {
				require.ErrorContains(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			now := cfg.clock()
			if len(tt.opts) == 0 {
				require.False(t, now.Before(before))
				require.False(t, now.After(time.Now()))
			} else {
				require.Equal(t, fixed, now)
			}
		})
	}
}
