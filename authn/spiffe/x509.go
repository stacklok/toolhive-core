// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/stacklok/toolhive-core/authn"
	"github.com/stacklok/toolhive-core/authn/internal/authnint"
)

const (
	minX509RSABits         = 2048
	defaultX509ChainLength = 16
)

var (
	oidX509SAN      = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidX509KeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}
	// emptyX509Subject is the DER encoding of an empty RDNSequence.
	emptyX509Subject = []byte{0x30, 0x00}
)

// PeerResult holds the workload identity and certificate lifetime verified from an X.509-SVID.
type PeerResult struct {
	Principal authn.Principal
	// ExpiresAt is the latest, across qualifying chains, of each chain's earliest NotAfter.
	ExpiresAt time.Time
}

// X509Config configures X.509-SVID peer verification. The zero value enforces
// the X.509-SVID validation rules (§5.2) and the leaf issuance rules (§4):
// BasicConstraints must be present, KeyUsage must be critical and include
// DigitalSignature, the SAN must be critical for an empty subject, and a
// present EKU extension must include both clientAuth and serverAuth.
type X509Config struct {
	// RelaxedLeafProfile enforces only the §5.2 validation rules, as go-spiffe
	// does: the leaf must not be a CA or have certificate or CRL signing key
	// usage, and the issuance rules above are not checked.
	RelaxedLeafProfile bool
	// MaxChainLength caps the number of certificates presented by the peer.
	// Zero defaults to 16 regardless of RelaxedLeafProfile. Negative values are invalid.
	MaxChainLength int
}

// X509Verifier verifies X.509-SVID peer certificate chains against per-domain
// bundles for client authentication. It is safe for concurrent use and needs no Close.
type X509Verifier struct {
	routes         map[string]Trust
	sortedDomains  []string
	clock          func() time.Time
	relaxedLeaf    bool
	maxChainLength int
}

// NewX509Verifier configures client certificate verification without fetching any
// bundles. Each verification reads the current bundle for the selected trust domain.
func NewX509Verifier(trusts []Trust, cfg X509Config, opts ...VerifierOption) (*X509Verifier, error) {
	validated, err := validateTrusts(trusts)
	if err != nil {
		return nil, err
	}
	vc, err := newVerifierConfig(opts...)
	if err != nil {
		return nil, err
	}
	maxChainLength := cfg.MaxChainLength
	switch {
	case maxChainLength < 0:
		return nil, errors.New("spiffe: max X.509 peer chain length must not be negative")
	case maxChainLength == 0:
		maxChainLength = defaultX509ChainLength
	}
	return &X509Verifier{
		routes:         validated,
		sortedDomains:  slices.Sorted(maps.Keys(validated)),
		clock:          vc.clock,
		relaxedLeaf:    cfg.RelaxedLeafProfile,
		maxChainLength: maxChainLength,
	}, nil
}

// VerifyPeer verifies certificate identity and trust, not possession of the leaf
// private key. Pass certificates parsed by crypto/x509 (for example by crypto/tls);
// the verifier relies on its parser rejecting duplicate extensions and malformed
// names. For TLS authentication, use the leaf-first PeerCertificates from
// an authenticated TLS connection, never certificates supplied in HTTP headers or
// bodies. A full handshake must prove possession of the leaf key. A resumed TLS
// session inherits the original authenticated session's peer identity; it does
// not prove possession of the leaf key again. Disable resumption if fresh proof
// of possession is required on each connection.
//
// Handshake verification does not replace request-time verification. Re-verify
// r.TLS.PeerCertificates on every request, including on reused HTTP/2 connections
// and resumed TLS 1.3 sessions, to enforce current trust and certificate validity.
// Only CA certificates in the selected bundle can anchor verification. A zero
// verification clock makes verification unavailable.
// Do not send errors from VerifyPeer through authn.Challenge; it is for Bearer
// authentication.
func (v *X509Verifier) VerifyPeer(ctx context.Context, certs []*x509.Certificate) (PeerResult, error) {
	if len(certs) == 0 || certs[0] == nil {
		return PeerResult{}, invalidSVID(authn.ReasonSubject, "missing X.509-SVID leaf certificate")
	}
	if len(certs) > v.maxChainLength {
		return PeerResult{}, invalidSVID(authn.ReasonSignature, "X.509-SVID peer chain length exceeds maximum")
	}
	if slices.Contains(certs[1:], nil) {
		return PeerResult{}, invalidSVID(authn.ReasonSignature, "X.509-SVID peer chain contains a nil intermediate")
	}
	leaf := certs[0]
	id, domain, err := x509LeafIdentity(leaf, !v.relaxedLeaf)
	if err != nil {
		return PeerResult{}, err
	}
	route, ok := v.routes[domain]
	if !ok {
		return PeerResult{}, invalidSVID(authn.ReasonUnknownTrustDomain, "no trust for the X.509-SVID trust domain")
	}
	now := v.clock()
	if now.IsZero() {
		// crypto/x509 would otherwise use the system clock for certificate validity.
		return PeerResult{}, authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonKeysUnavailable), true,
			errors.New("X.509-SVID verification clock returned zero time"))
	}
	roots, err := x509VerificationRoots(ctx, route, now)
	if err != nil {
		return PeerResult{}, err
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return PeerResult{}, mapX509VerifyError(err, now)
	}
	expiresAt, ok := x509ChainExpiry(chains)
	if !ok {
		return PeerResult{}, invalidSVID(authn.ReasonSignature, "no verified X.509-SVID chain meets the RSA key size requirement")
	}
	p := authn.Principal{
		Subject: id,
		Trust:   authn.TrustRef{ID: route.ID, TrustDomain: route.TrustDomain, Tag: route.Tag},
	}
	authnint.StampMethod(&p, string(authn.MethodSPIFFEX509))
	return PeerResult{Principal: p, ExpiresAt: expiresAt}, nil
}

// RootCertificates returns TLS ClientCAs hints in trust-domain then DER order,
// without duplicates. It skips stale trusts, unavailable bundles, and entries
// that are nil or not CA certificates. A zero verification clock yields no hints.
// The result slice belongs to the caller; the certificates and
// their referenced data are shared and must be treated as read-only. Never use
// these aggregated hints for authentication: VerifyPeer uses only the roots
// of the trust domain claimed by the leaf.
func (v *X509Verifier) RootCertificates(ctx context.Context) []*x509.Certificate {
	now := v.clock()
	if now.IsZero() {
		return nil
	}
	var hints []*x509.Certificate
	seen := make(map[string]struct{})
	for _, domain := range v.sortedDomains {
		route := v.routes[domain]
		if trustStale(route.NotAfter, now) {
			continue
		}
		bundle, err := route.Source.Bundle(ctx)
		if err != nil {
			continue
		}
		var roots []*x509.Certificate
		for _, cert := range bundle.X509Authorities {
			if cert == nil || !cert.IsCA {
				continue
			}
			der := string(cert.Raw) // Certificate.Equal compares Raw for non-nil certificates.
			if _, ok := seen[der]; !ok {
				seen[der] = struct{}{}
				roots = append(roots, cert)
			}
		}
		slices.SortFunc(roots, func(a, b *x509.Certificate) int { return bytes.Compare(a.Raw, b.Raw) })
		hints = append(hints, roots...)
	}
	return hints
}

func x509LeafIdentity(leaf *x509.Certificate, strict bool) (id, domain string, err error) {
	san := x509Extension(leaf, oidX509SAN)
	if san == nil {
		return "", "", invalidSVID(authn.ReasonSubject, "missing X.509-SVID subject alternative name extension")
	}
	id, err = x509WorkloadURI(san.Value)
	if err != nil {
		return "", "", err
	}
	domain, _, err = ParseWorkloadID(id)
	if err != nil {
		return "", "", invalidSVID(authn.ReasonSubject, "X.509-SVID URI SAN is not a SPIFFE workload ID")
	}
	if leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return "", "", invalidSVID(authn.ReasonSignature, "X.509-SVID leaf is a CA or has signing authority")
	}
	if strict {
		if err := checkStrictX509Leaf(leaf, san); err != nil {
			return "", "", err
		}
	}
	return id, domain, nil
}

func x509Extension(cert *x509.Certificate, oid asn1.ObjectIdentifier) *pkix.Extension {
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(oid) {
			return &cert.Extensions[i]
		}
	}
	return nil
}

// x509WorkloadURI returns the single URI SAN as encoded. It reads the raw
// extension because Certificate.URIs is normalized by url.Parse, which would
// turn an uppercase SPIFFE:// scheme into spiffe://.
func x509WorkloadURI(der []byte) (string, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence {
		return "", invalidSVID(authn.ReasonSubject, "invalid X.509-SVID subject alternative name sequence")
	}
	var uri []byte
	for names := seq.Bytes; len(names) != 0; {
		var name asn1.RawValue
		if names, err = asn1.Unmarshal(names, &name); err != nil {
			return "", invalidSVID(authn.ReasonSubject, "invalid X.509-SVID subject alternative name")
		}
		if name.Class != asn1.ClassContextSpecific || name.Tag != 6 {
			continue
		}
		if uri != nil || name.IsCompound {
			return "", invalidSVID(authn.ReasonSubject, "X.509-SVID must contain exactly one valid URI SAN")
		}
		uri = name.Bytes
	}
	if uri == nil {
		return "", invalidSVID(authn.ReasonSubject, "missing X.509-SVID URI SAN")
	}
	return string(uri), nil
}

func checkStrictX509Leaf(leaf *x509.Certificate, san *pkix.Extension) error {
	keyUsage := x509Extension(leaf, oidX509KeyUsage)
	if keyUsage == nil || !keyUsage.Critical || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return invalidSVID(authn.ReasonSignature, "X.509-SVID leaf requires critical key usage with digital signature")
	}
	if !leaf.BasicConstraintsValid {
		return invalidSVID(authn.ReasonSignature, "X.509-SVID leaf requires basic constraints")
	}
	if bytes.Equal(leaf.RawSubject, emptyX509Subject) && !san.Critical {
		return invalidSVID(authn.ReasonSubject, "X.509-SVID requires a critical SAN when the subject is empty")
	}
	if len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 0 {
		if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			return invalidSVID(authn.ReasonSignature, "X.509-SVID leaf extended key usage requires both clientAuth and serverAuth")
		}
	}
	return nil
}

func x509VerificationRoots(ctx context.Context, route Trust, now time.Time) (*x509.CertPool, error) {
	if trustStale(route.NotAfter, now) {
		return nil, authnint.NewError(string(authn.CodeUnavailable), string(authn.ReasonTrustStale), true,
			errors.New("X.509-SVID trust is past its NotAfter"))
	}
	bundle, err := route.Source.Bundle(ctx)
	if err != nil {
		return nil, bundleSourceError(err, "X.509-SVID")
	}
	var roots *x509.CertPool
	for _, cert := range bundle.X509Authorities {
		// Bundle entries are signing authorities, not pins for workload leaves.
		if cert == nil || !cert.IsCA {
			continue
		}
		if roots == nil {
			roots = x509.NewCertPool()
		}
		roots.AddCert(cert)
	}
	if roots == nil {
		return nil, invalidSVID(authn.ReasonSignature, "X.509-SVID bundle has no X.509 authorities")
	}
	return roots, nil
}

func mapX509VerifyError(err error, now time.Time) error {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		if invalid.Cert != nil && now.Before(invalid.Cert.NotBefore) {
			return invalidSVID(authn.ReasonNotYetValid, "X.509-SVID chain certificate is not yet valid")
		}
		return invalidSVID(authn.ReasonExpired, "X.509-SVID chain certificate has expired")
	}
	// Do not expose verifier details, which can include peer certificate names.
	return invalidSVID(authn.ReasonSignature, "X.509-SVID chain verification failed")
}

func x509ChainExpiry(chains [][]*x509.Certificate) (latest time.Time, ok bool) {
	for _, chain := range chains {
		if expiry, strong := x509StrongChainExpiry(chain); strong && (!ok || expiry.After(latest)) {
			latest, ok = expiry, true
		}
	}
	return latest, ok
}

func x509StrongChainExpiry(chain []*x509.Certificate) (time.Time, bool) {
	expiry := chain[0].NotAfter
	for _, cert := range chain {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok && (pub == nil || pub.N == nil || pub.N.BitLen() < minX509RSABits) {
			return time.Time{}, false
		}
		if cert.NotAfter.Before(expiry) {
			expiry = cert.NotAfter
		}
	}
	return expiry, true
}
