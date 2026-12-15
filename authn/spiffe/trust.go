// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
)

const maxTrustIDLength = 256

// Trust anchors one SPIFFE trust domain for JWT-SVID or X.509-SVID verification.
type Trust struct {
	// ID defaults to TrustDomain. It must be unique, at most 256 bytes, and
	// contain no control characters.
	ID string
	// TrustDomain is required and must be a bare lowercase SPIFFE trust domain.
	TrustDomain string
	// Source is required and provides the current bundle for TrustDomain.
	Source BundleSource
	// Audiences optionally overrides the JWT verifier's default audiences for
	// this trust domain. It does not affect X.509-SVID verification.
	Audiences []string
	// NotAfter, if set, is the time at which this trust goes stale.
	NotAfter time.Time
	// Tag is returned unchanged in Principal.Trust.Tag for host binding.
	Tag any
}

// VerifierOption configures shared verifier behavior.
type VerifierOption func(*verifierConfig)

type verifierConfig struct {
	clock func() time.Time
}

// WithClock overrides the wall clock used for NotAfter, JWT temporal claims,
// and X.509 certificate validity. The default is time.Now. A nil clock is
// rejected at construction. The clock must be safe for concurrent use.
func WithClock(clock func() time.Time) VerifierOption {
	return func(c *verifierConfig) { c.clock = clock }
}

func newVerifierConfig(opts ...VerifierOption) (verifierConfig, error) {
	cfg := verifierConfig{clock: time.Now}
	for i, opt := range opts {
		if opt == nil {
			return verifierConfig{}, fmt.Errorf("spiffe: verifier option %d is nil", i)
		}
		opt(&cfg)
		if cfg.clock == nil {
			return verifierConfig{}, errors.New("spiffe: clock must not be nil")
		}
	}
	return cfg, nil
}

// validateTrusts returns validated copies of the trusts keyed by trust domain.
// It does not call any BundleSource or inspect any bundle material.
func validateTrusts(trusts []Trust) (map[string]Trust, error) {
	if len(trusts) == 0 {
		return nil, errors.New("spiffe: at least one trust is required")
	}
	routes := make(map[string]Trust, len(trusts))
	ids := make(map[string]struct{}, len(trusts))
	for i, trust := range trusts {
		td := trust.TrustDomain
		if err := ValidateTrustDomain(td); err != nil {
			return nil, fmt.Errorf("spiffe: trust %d: %w", i, err)
		}
		if _, exists := routes[td]; exists {
			return nil, fmt.Errorf("spiffe: duplicate trust domain %q", td)
		}
		if nilBundleSource(trust.Source) {
			return nil, fmt.Errorf("spiffe: trust domain %q requires a bundle source", td)
		}
		if trust.ID == "" {
			trust.ID = td
		}
		if len(trust.ID) > maxTrustIDLength || strings.ContainsFunc(trust.ID, unicode.IsControl) {
			return nil, fmt.Errorf("spiffe: trust domain %q has an invalid ID", td)
		}
		if _, exists := ids[trust.ID]; exists {
			return nil, fmt.Errorf("spiffe: duplicate trust ID %q", trust.ID)
		}
		ids[trust.ID] = struct{}{}
		trust.Audiences = slices.Clone(trust.Audiences)
		routes[td] = trust
	}
	return routes, nil
}

func nilBundleSource(source BundleSource) bool {
	if source == nil {
		return true
	}
	v := reflect.ValueOf(source)
	// A nil map, slice, or channel can be a usable receiver without
	// initialization. Do not reject value sources just for being zero-valued.
	return (v.Kind() == reflect.Pointer || v.Kind() == reflect.Func) && v.IsNil()
}

// trustStale reports whether a trust with the given NotAfter is stale at now.
// NotAfter is exclusive: a trust is stale from that instant on.
func trustStale(notAfter, now time.Time) bool {
	return !notAfter.IsZero() && !now.Before(notAfter)
}
