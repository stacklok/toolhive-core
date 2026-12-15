// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"slices"

	"github.com/stacklok/toolhive-core/authn"
	"github.com/stacklok/toolhive-core/authn/internal/authnint"
)

// Bundle holds verification authorities for one SPIFFE trust domain. The
// certificates and public keys, including any data they reference, may be
// shared and must be treated as read-only by producers and consumers.
type Bundle struct {
	X509Authorities []*x509.Certificate
	// JWTAuthorities contains verification keys, each with a non-empty KeyID.
	JWTAuthorities []authn.PublicKey
}

// BundleSource returns the current verification bundle for one trust domain.
// Implementations must be safe for concurrent use and should serve from memory.
// Hosts holding pushed or database trust snapshots can implement this directly.
type BundleSource interface {
	// Bundle returns a snapshot. The source must not mutate the returned slices;
	// callers that need to edit the slices must copy them unless the source
	// explicitly transfers ownership. Authority pointees are always read-only.
	Bundle(ctx context.Context) (Bundle, error)
}

// ErrBundleStale signals that cached bundle material exceeded its staleness
// bound. Verifiers map it to authn.CodeUnavailable / authn.ReasonKeysStale.
var ErrBundleStale = errors.New("spiffe: bundle is stale")

type staticBundle struct{ bundle Bundle }

// StaticBundle returns an immutable BundleSource. It copies both input slices
// and gives each caller its own slices; certificate and key data are shared
// and remain read-only. It excludes nil certificates and JWT keys with an
// empty KeyID or nil key.
func StaticBundle(b Bundle) BundleSource {
	return staticBundle{bundle: Bundle{
		X509Authorities: slices.DeleteFunc(slices.Clone(b.X509Authorities), func(cert *x509.Certificate) bool {
			return cert == nil
		}),
		JWTAuthorities: slices.DeleteFunc(slices.Clone(b.JWTAuthorities), func(key authn.PublicKey) bool {
			return !hasJWTKeyAndID(key)
		}),
	}}
}

func (s staticBundle) Bundle(_ context.Context) (Bundle, error) {
	return Bundle{
		X509Authorities: slices.Clone(s.bundle.X509Authorities),
		JWTAuthorities:  slices.Clone(s.bundle.JWTAuthorities),
	}, nil
}

func hasJWTKeyAndID(key authn.PublicKey) bool {
	if key.KeyID == "" || key.Key == nil {
		return false
	}
	// PublicKey's pointer and slice key types can carry typed nils.
	v := reflect.ValueOf(key.Key)
	if v.Kind() == reflect.Pointer || v.Kind() == reflect.Slice {
		return !v.IsNil()
	}
	return true
}

type unavailableBundleSource struct{ err error }

// UnavailableBundleSource returns a BundleSource that always returns err,
// allowing a registered trust domain to report unavailability while its
// snapshot loads. If err is nil, the source returns a default error.
func UnavailableBundleSource(err error) BundleSource {
	if err == nil {
		err = errors.New("spiffe: bundle is unavailable")
	}
	return unavailableBundleSource{err: err}
}

func (s unavailableBundleSource) Bundle(_ context.Context) (Bundle, error) {
	return Bundle{}, s.err
}

// bundleSourceErr keeps the source error available to errors.Is/As without
// putting its text, which may carry source-private detail, in Error().
type bundleSourceErr struct {
	detail string
	cause  error
}

func (e bundleSourceErr) Error() string { return e.detail }
func (e bundleSourceErr) Unwrap() error { return e.cause }

// bundleSourceError maps a BundleSource error to authn.CodeUnavailable:
// ErrBundleStale becomes ReasonKeysStale and anything else ReasonKeysUnavailable.
// kind names the SVID type in the error text.
func bundleSourceError(err error, kind string) error {
	if errors.Is(err, ErrBundleStale) {
		return authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonKeysStale), true,
			bundleSourceErr{detail: kind + " bundle is stale", cause: err})
	}
	return authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonKeysUnavailable), true,
		bundleSourceErr{detail: kind + " bundle is unavailable", cause: err})
}
