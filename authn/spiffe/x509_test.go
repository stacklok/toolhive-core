// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffe

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/authn"
)

const x509TestDomain = "example.org"
const x509TestID = "spiffe://" + x509TestDomain + "/workload"

func x509TestTime() time.Time { return time.Unix(1_800_000_000, 0).UTC() }

func x509TestKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func x509TestTemplate(serial int64, ca bool) x509.Certificate {
	cert := x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("test-cert-%d", serial)},
		NotBefore: x509TestTime().Add(-time.Hour), NotAfter: x509TestTime().Add(8 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		cert.KeyUsage |= x509.KeyUsageCertSign
	} else {
		cert.URIs = []*url.URL{{Scheme: "spiffe", Host: x509TestDomain, Path: "/workload"}}
	}
	return cert
}

func x509TestIssue(t *testing.T, template x509.Certificate, key crypto.Signer, parent *x509.Certificate, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent, signer = &template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, parent, key.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func x509TestRoot(t *testing.T, serial int64) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := x509TestKey(t)
	return x509TestIssue(t, x509TestTemplate(serial, true), key, nil, nil), key
}

func x509TestTrust(roots ...*x509.Certificate) Trust {
	return Trust{TrustDomain: x509TestDomain, Source: StaticBundle(Bundle{X509Authorities: roots})}
}

func x509TestVerifier(t *testing.T, cfg X509Config, trusts ...Trust) *X509Verifier {
	t.Helper()
	v, err := NewX509Verifier(trusts, cfg, WithClock(x509TestTime))
	require.NoError(t, err)
	return v
}

func requireX509Rejection(t *testing.T, got PeerResult, err error, code authn.Code, reason authn.Reason) {
	t.Helper()
	require.Equal(t, PeerResult{}, got)
	var authErr *authn.Error
	require.ErrorAs(t, err, &authErr)
	require.Equal(t, code, authErr.Code)
	require.Equal(t, reason, authErr.Reason)
	require.False(t, authn.PossiblyOpaque(err))
	require.NotEqual(t, authn.ReasonMalformed, authErr.Reason)
	status := http.StatusUnauthorized
	if code == authn.CodeUnavailable {
		status = http.StatusServiceUnavailable
	}
	require.Equal(t, status, authErr.HTTPStatus())
}

func TestX509VerifierConstruction(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		trusts []Trust
		cfg    X509Config
		opts   []VerifierOption
	}{
		{name: "no trusts"},
		{name: "negative cap", trusts: []Trust{x509TestTrust()}, cfg: X509Config{MaxChainLength: -1}},
		{name: "reject nil clock option", trusts: []Trust{x509TestTrust()}, opts: []VerifierOption{WithClock(nil)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := NewX509Verifier(tt.trusts, tt.cfg, tt.opts...)
			require.Error(t, err)
			require.Nil(t, v)
		})
	}
}

func TestX509VerifierPrincipal(t *testing.T) {
	t.Parallel()
	rootTemplate := x509TestTemplate(1, true)
	rootTemplate.NotAfter = x509TestTime().Add(4 * time.Hour) // Before the leaf's NotAfter.
	key := x509TestKey(t)
	root := x509TestIssue(t, rootTemplate, key, nil, nil)
	leaf := x509TestIssue(t, x509TestTemplate(2, false), x509TestKey(t), root, key)
	trust := x509TestTrust(root)
	tag := new(int)
	trust.ID, trust.Tag = "peer-trust", tag
	v := x509TestVerifier(t, X509Config{}, trust)
	got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
	require.NoError(t, err)
	require.Equal(t, authn.MethodSPIFFEX509, got.Principal.Method())
	require.Equal(t, x509TestID, got.Principal.Subject)
	require.Empty(t, got.Principal.Issuer)
	require.Nil(t, got.Principal.Claims)
	require.Nil(t, got.Principal.Scopes)
	require.Equal(t, authn.TrustRef{ID: trust.ID, TrustDomain: x509TestDomain, Tag: tag}, got.Principal.Trust)
	require.Same(t, tag, got.Principal.Trust.Tag)
	require.Equal(t, root.NotAfter, got.ExpiresAt)
}

func TestX509VerifierPeerChainLength(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	leaf := x509TestIssue(t, x509TestTemplate(2, false), x509TestKey(t), root, key)
	const errChainLength = "chain length exceeds maximum"
	for _, tt := range []struct {
		name       string
		cfg        X509Config
		length     int
		bad        []*x509.Certificate
		want       authn.Reason
		wantDetail string
	}{
		{name: "empty", want: authn.ReasonSubject},
		{name: "nil leaf", bad: []*x509.Certificate{nil}, want: authn.ReasonSubject},
		{name: "nil intermediate", bad: []*x509.Certificate{leaf, nil}, want: authn.ReasonSignature, wantDetail: "nil intermediate"},
		{name: "default at cap", length: 16},
		{name: "default over cap", length: 17, want: authn.ReasonSignature, wantDetail: errChainLength},
		{name: "relaxed at cap", cfg: X509Config{RelaxedLeafProfile: true}, length: 16},
		{name: "relaxed over cap", cfg: X509Config{RelaxedLeafProfile: true}, length: 17, want: authn.ReasonSignature, wantDetail: errChainLength},
		{name: "custom higher cap", cfg: X509Config{MaxChainLength: 17}, length: 17},
		{name: "lower cap", cfg: X509Config{MaxChainLength: 4}, length: 5, want: authn.ReasonSignature, wantDetail: errChainLength},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			peer := tt.bad
			if tt.length > 0 {
				parent, signer := root, key
				peer = make([]*x509.Certificate, tt.length)
				for i := len(peer) - 1; i >= 0; i-- {
					certKey := x509TestKey(t)
					peer[i] = x509TestIssue(t, x509TestTemplate(int64(i)+3, i != 0), certKey, parent, signer)
					parent, signer = peer[i], certKey
				}
			}
			v := x509TestVerifier(t, tt.cfg, x509TestTrust(root))
			got, err := v.VerifyPeer(t.Context(), peer)
			if tt.want == "" {
				require.NoError(t, err)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, tt.want)
				if tt.wantDetail != "" {
					require.ErrorContains(t, err, tt.wantDetail)
				}
			}
		})
	}
}

func x509TestSAN(t *testing.T, critical bool, names ...asn1.RawValue) pkix.Extension {
	t.Helper()
	der, err := asn1.Marshal(names)
	require.NoError(t, err)
	return pkix.Extension{Id: oidX509SAN, Critical: critical, Value: der}
}

func x509TestURI(raw string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(raw)}
}

func TestX509VerifierSAN(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	v := x509TestVerifier(t, X509Config{}, x509TestTrust(root))
	uri := x509TestURI(x509TestID)
	dns := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("workload.example.org")}
	for _, tt := range []struct {
		name  string
		names []asn1.RawValue
		want  authn.Reason
	}{
		{name: "URI plus DNS", names: []asn1.RawValue{uri, dns}},
		{name: "missing extension", want: authn.ReasonSubject},
		{name: "DNS only", names: []asn1.RawValue{dns}, want: authn.ReasonSubject},
		{name: "two URIs", names: []asn1.RawValue{uri, uri}, want: authn.ReasonSubject},
		{name: "uppercase scheme", names: []asn1.RawValue{x509TestURI("SPIFFE://example.org/workload")}, want: authn.ReasonSubject},
		{name: "domain only", names: []asn1.RawValue{x509TestURI("spiffe://example.org")}, want: authn.ReasonSubject},
		{name: "empty URI", names: []asn1.RawValue{x509TestURI("")}, want: authn.ReasonSubject},
		{name: "oversized URI", names: []asn1.RawValue{x509TestURI(x509TestID + strings.Repeat("a", maxIDLength))},
			want: authn.ReasonSubject},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			template := x509TestTemplate(2, false)
			template.URIs = nil
			if tt.names != nil {
				template.ExtraExtensions = []pkix.Extension{x509TestSAN(t, false, tt.names...)}
			}
			leaf := x509TestIssue(t, template, x509TestKey(t), root, key)
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, x509TestID, got.Principal.Subject)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, tt.want)
			}
		})
	}
}

func TestX509VerifierLeafProfiles(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	defaultV := x509TestVerifier(t, X509Config{}, x509TestTrust(root))
	relaxedV := x509TestVerifier(t, X509Config{RelaxedLeafProfile: true}, x509TestTrust(root))
	oidBasicConstraints := asn1.ObjectIdentifier{2, 5, 29, 19}
	for _, tt := range []struct {
		name        string
		configure   func(*x509.Certificate)
		wantRelaxed authn.Reason
		wantDefault authn.Reason
	}{
		{name: "noncritical CA=false constraints, no EKU", configure: func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidBasicConstraints, Value: []byte{0x30, 0x00}}}
		}},
		{name: "client EKU only", configure: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}, wantDefault: authn.ReasonSignature},
		{name: "dual plus unknown EKUs", configure: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
		}},
		{name: "no basic constraints", configure: func(c *x509.Certificate) {
			c.BasicConstraintsValid = false
		}, wantDefault: authn.ReasonSignature},
		{name: "no key usage", configure: func(c *x509.Certificate) {
			c.KeyUsage = 0
		}, wantDefault: authn.ReasonSignature},
		{name: "noncritical key usage", configure: func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidX509KeyUsage, Value: []byte{0x03, 0x02, 0x07, 0x80}}}
		}, wantDefault: authn.ReasonSignature},
		{name: "no digital signature", configure: func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageKeyEncipherment
		}, wantDefault: authn.ReasonSignature},
		{name: "empty subject, critical SAN", configure: func(c *x509.Certificate) {
			c.Subject, c.URIs = pkix.Name{}, nil
			c.ExtraExtensions = []pkix.Extension{x509TestSAN(t, true, x509TestURI(x509TestID))}
		}},
		{name: "empty subject, noncritical SAN", configure: func(c *x509.Certificate) {
			c.Subject, c.URIs = pkix.Name{}, nil
			c.ExtraExtensions = []pkix.Extension{x509TestSAN(t, false, x509TestURI(x509TestID))}
		}, wantDefault: authn.ReasonSubject},
		{name: "CA leaf", configure: func(c *x509.Certificate) {
			c.IsCA = true
		}, wantRelaxed: authn.ReasonSignature, wantDefault: authn.ReasonSignature},
		{name: "certificate signing leaf", configure: func(c *x509.Certificate) {
			c.KeyUsage |= x509.KeyUsageCertSign
		}, wantRelaxed: authn.ReasonSignature, wantDefault: authn.ReasonSignature},
		{name: "CRL signing leaf", configure: func(c *x509.Certificate) {
			c.KeyUsage |= x509.KeyUsageCRLSign
		}, wantRelaxed: authn.ReasonSignature, wantDefault: authn.ReasonSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			template := x509TestTemplate(2, false)
			tt.configure(&template)
			leaf := x509TestIssue(t, template, x509TestKey(t), root, key)
			for _, profile := range []struct {
				v    *X509Verifier
				want authn.Reason
			}{{defaultV, tt.wantDefault}, {relaxedV, tt.wantRelaxed}} {
				got, err := profile.v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
				if profile.want == "" {
					require.NoError(t, err)
				} else {
					requireX509Rejection(t, got, err, authn.CodeInvalidToken, profile.want)
				}
			}
		})
	}
}

func TestX509VerifierTrustIsolation(t *testing.T) {
	t.Parallel()
	rootA, keyA := x509TestRoot(t, 1)
	rootB, keyB := x509TestRoot(t, 2)
	for _, tt := range []struct {
		name   string
		domain string
		issuer *x509.Certificate
		key    crypto.Signer
		want   authn.Reason
	}{
		{name: "selected trust", domain: x509TestDomain, issuer: rootA, key: keyA},
		{name: "other domain CA cannot authenticate", domain: x509TestDomain, issuer: rootB, key: keyB, want: authn.ReasonSignature},
		{name: "unknown domain", domain: "unknown.example", issuer: rootA, key: keyA, want: authn.ReasonUnknownTrustDomain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// The other domain's bundle must never be read.
			otherSource := &jwtTestSource{source: StaticBundle(Bundle{X509Authorities: []*x509.Certificate{rootB}})}
			other := Trust{TrustDomain: "other-spiffe.example", Source: otherSource}
			v := x509TestVerifier(t, X509Config{}, other, x509TestTrust(rootA))
			template := x509TestTemplate(3, false)
			template.URIs[0].Host = tt.domain
			leaf := x509TestIssue(t, template, x509TestKey(t), tt.issuer, tt.key)
			// Sending the signing CA with the peer chain must not make it trusted.
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf, tt.issuer})
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, x509TestDomain, got.Principal.Trust.ID)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, tt.want)
			}
			require.Zero(t, otherSource.calls.Load())
		})
	}
}

func TestX509VerifierRejectsLeafPins(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	unrelated, _ := x509TestRoot(t, 2)
	leaf := x509TestIssue(t, x509TestTemplate(3, false), x509TestKey(t), root, key)
	for _, tt := range []struct {
		name string
		ca   *x509.Certificate
		want authn.Reason
	}{
		{name: "leaf alone", want: authn.ReasonSignature},
		{name: "leaf with unrelated CA", ca: unrelated, want: authn.ReasonSignature},
		{name: "signing CA still establishes trust", ca: root},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := x509TestVerifier(t, X509Config{}, x509TestTrust(leaf, tt.ca))
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, x509TestID, got.Principal.Subject)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, tt.want)
			}
			if tt.ca == nil {
				require.Empty(t, v.RootCertificates(t.Context()))
			} else {
				require.Equal(t, []*x509.Certificate{tt.ca}, v.RootCertificates(t.Context()))
			}
		})
	}
}

func TestX509VerifierZeroClock(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	leaf := x509TestIssue(t, x509TestTemplate(2, false), x509TestKey(t), root, key)
	// A zero clock must not read the bundle.
	source := &jwtTestSource{source: x509TestTrust(root).Source}
	trust := Trust{TrustDomain: x509TestDomain, Source: source}
	v, err := NewX509Verifier([]Trust{trust}, X509Config{}, WithClock(func() time.Time { return time.Time{} }))
	require.NoError(t, err)
	got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
	requireX509Rejection(t, got, err, authn.CodeUnavailable, authn.ReasonKeysUnavailable)
	require.ErrorContains(t, err, "clock")
	require.Empty(t, v.RootCertificates(t.Context()))
	require.Zero(t, source.calls.Load())
}

func TestX509VerifierLiveBundle(t *testing.T) {
	t.Parallel()
	oldRoot, oldKey := x509TestRoot(t, 1)
	newRoot, newKey := x509TestRoot(t, 2)
	oldLeaf := x509TestIssue(t, x509TestTemplate(3, false), x509TestKey(t), oldRoot, oldKey)
	newLeaf := x509TestIssue(t, x509TestTemplate(4, false), x509TestKey(t), newRoot, newKey)
	// Construction reads nothing; each call below reads the current snapshot once.
	var current atomic.Pointer[Bundle]
	var calls atomic.Int32
	source := funcSource(func(context.Context) (Bundle, error) {
		calls.Add(1)
		return *current.Load(), nil
	})
	current.Store(&Bundle{X509Authorities: []*x509.Certificate{oldRoot}})
	v := x509TestVerifier(t, X509Config{}, Trust{TrustDomain: x509TestDomain, Source: source})
	require.Zero(t, calls.Load())
	_, err := v.VerifyPeer(t.Context(), []*x509.Certificate{oldLeaf})
	require.NoError(t, err)
	current.Store(&Bundle{X509Authorities: []*x509.Certificate{nil, newRoot}})
	got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{oldLeaf})
	requireX509Rejection(t, got, err, authn.CodeInvalidToken, authn.ReasonSignature)
	_, err = v.VerifyPeer(t.Context(), []*x509.Certificate{newLeaf})
	require.NoError(t, err)
	require.EqualValues(t, 3, calls.Load())
	require.Equal(t, []*x509.Certificate{newRoot}, v.RootCertificates(t.Context()))
	require.EqualValues(t, 4, calls.Load())
}

func TestX509VerifierBundleErrors(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	leaf := x509TestIssue(t, x509TestTemplate(2, false), x509TestKey(t), root, key)
	unavailable := errors.New("private source detail\nINJECTED")
	for _, tt := range []struct {
		name      string
		roots     []*x509.Certificate
		sourceErr error
		cause     error
		stale     bool
		code      authn.Code
		want      authn.Reason
	}{
		{name: "nil authorities", roots: []*x509.Certificate{nil}, code: authn.CodeInvalidToken, want: authn.ReasonSignature},
		{name: "stale bundle", sourceErr: fmt.Errorf("snapshot: %w", ErrBundleStale), cause: ErrBundleStale,
			code: authn.CodeUnavailable, want: authn.ReasonKeysStale},
		{name: "unavailable bundle", sourceErr: unavailable, cause: unavailable, code: authn.CodeUnavailable, want: authn.ReasonKeysUnavailable},
		{name: "trust stale at NotAfter", stale: true, code: authn.CodeUnavailable, want: authn.ReasonTrustStale},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			source := funcSource(func(context.Context) (Bundle, error) {
				calls.Add(1)
				return Bundle{X509Authorities: tt.roots}, tt.sourceErr
			})
			trust := Trust{TrustDomain: x509TestDomain, Source: source}
			if tt.stale {
				trust.NotAfter = x509TestTime() // A stale trust must not read the bundle.
			}
			v := x509TestVerifier(t, X509Config{}, trust)
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf})
			requireX509Rejection(t, got, err, tt.code, tt.want)
			if tt.cause != nil {
				require.ErrorIs(t, err, tt.cause)
			}
			require.NotContains(t, err.Error(), "INJECTED")
			if tt.stale {
				require.Zero(t, calls.Load())
			} else {
				require.EqualValues(t, 1, calls.Load())
			}
		})
	}
}

func TestX509VerifierValidity(t *testing.T) {
	t.Parallel()
	const injectedName = "test certificate\nINJECTED"
	for _, tt := range []struct {
		name    string
		invalid int64 // Serial number of the certificate outside its validity period.
		future  bool
		want    authn.Reason
	}{
		{name: "expired leaf", invalid: 3, want: authn.ReasonExpired},
		{name: "future leaf", invalid: 3, future: true, want: authn.ReasonNotYetValid},
		{name: "expired intermediate", invalid: 2, want: authn.ReasonExpired},
		{name: "future intermediate", invalid: 2, future: true, want: authn.ReasonNotYetValid},
		{name: "expired root", invalid: 1, want: authn.ReasonExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := x509TestTime()
			var certs []*x509.Certificate
			var parent *x509.Certificate
			var signer crypto.Signer
			for serial := int64(1); serial <= 3; serial++ {
				template := x509TestTemplate(serial, serial != 3)
				if serial == tt.invalid {
					template.Subject.CommonName = injectedName
					if tt.future {
						template.NotBefore = now.Add(time.Minute)
					} else {
						template.NotAfter = now.Add(-time.Minute)
					}
				}
				key := x509TestKey(t)
				parent = x509TestIssue(t, template, key, parent, signer)
				certs, signer = append(certs, parent), key
			}
			root, inter, leaf := certs[0], certs[1], certs[2]
			roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(root)
			intermediates.AddCert(inter)
			_, verifyErr := leaf.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			})
			require.Error(t, verifyErr)
			want := tt.want
			if tt.invalid != 3 {
				// Go may hide an issuer's validity error inside UnknownAuthorityError.
				// A verifier must not infer validity from that error's text. Asking
				// crypto/x509 which error it returns is deliberate: it keeps this test
				// correct across Go versions that report issuer validity differently.
				var invalid x509.CertificateInvalidError
				if !errors.As(verifyErr, &invalid) || invalid.Reason != x509.Expired {
					want = authn.ReasonSignature
				}
			}
			v := x509TestVerifier(t, X509Config{}, x509TestTrust(root))
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf, inter})
			requireX509Rejection(t, got, err, authn.CodeInvalidToken, want)
			require.NotContains(t, err.Error(), "\n")
			require.NotContains(t, err.Error(), injectedName)
		})
	}
}

func TestX509VerifierClientAuth(t *testing.T) {
	t.Parallel()
	root, key := x509TestRoot(t, 1)
	for _, tt := range []struct {
		name     string
		leafEKU  []x509.ExtKeyUsage
		interEKU []x509.ExtKeyUsage
		want     authn.Reason
	}{
		{name: "client leaf and intermediate", leafEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			interEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{name: "server only leaf", leafEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, want: authn.ReasonSignature},
		{name: "code signing CA, client leaf", interEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			leafEKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, want: authn.ReasonSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			interTemplate := x509TestTemplate(2, true)
			interTemplate.ExtKeyUsage = tt.interEKU
			interKey := x509TestKey(t)
			inter := x509TestIssue(t, interTemplate, interKey, root, key)
			leafTemplate := x509TestTemplate(3, false)
			leafTemplate.ExtKeyUsage = tt.leafEKU
			leaf := x509TestIssue(t, leafTemplate, x509TestKey(t), inter, interKey)
			// Relaxed, so the chain-wide clientAuth check is what rejects.
			v := x509TestVerifier(t, X509Config{RelaxedLeafProfile: true}, x509TestTrust(root))
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{leaf, inter})
			if tt.want == "" {
				require.NoError(t, err)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, tt.want)
			}
		})
	}
}

func TestX509VerifierRSAKeySize(t *testing.T) {
	t.Parallel()
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	strong, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, tt := range []struct {
		name string
		weak int64
	}{
		{name: "2048 bit RSA root"},
		{name: "1024 bit RSA root", weak: 1},
		{name: "1024 bit RSA intermediate", weak: 2},
		{name: "1024 bit RSA leaf", weak: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var chain []*x509.Certificate
			var parent *x509.Certificate
			var signer crypto.Signer
			for serial := int64(1); serial <= 3; serial++ {
				var key crypto.Signer
				switch serial {
				case tt.weak:
					key = weak
				case 1:
					key = strong
				default:
					key = x509TestKey(t)
				}
				parent = x509TestIssue(t, x509TestTemplate(serial, serial != 3), key, parent, signer)
				chain, signer = append(chain, parent), key
			}
			v := x509TestVerifier(t, X509Config{}, x509TestTrust(chain[0]))
			got, err := v.VerifyPeer(t.Context(), []*x509.Certificate{chain[2], chain[1]})
			if tt.weak == 0 {
				require.NoError(t, err)
			} else {
				requireX509Rejection(t, got, err, authn.CodeInvalidToken, authn.ReasonSignature)
			}
		})
	}
}

func TestX509VerifierMultiChainExpiry(t *testing.T) {
	t.Parallel()
	rootA, keyA := x509TestRoot(t, 1)
	rootB, keyB := x509TestRoot(t, 2)
	interKey := x509TestKey(t)
	interTemplate := x509TestTemplate(3, true)
	interTemplate.NotAfter = x509TestTime().Add(2 * time.Hour)
	short := x509TestIssue(t, interTemplate, interKey, rootA, keyA)
	interTemplate.SerialNumber = big.NewInt(4)
	interTemplate.NotAfter = x509TestTime().Add(6 * time.Hour)
	long := x509TestIssue(t, interTemplate, interKey, rootB, keyB)
	leafTemplate := x509TestTemplate(5, false)
	leafTemplate.NotAfter = x509TestTime().Add(4 * time.Hour)
	leaf := x509TestIssue(t, leafTemplate, x509TestKey(t), short, interKey)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	weakRoot := x509TestIssue(t, x509TestTemplate(6, true), weakKey, nil, nil)
	interTemplate.SerialNumber = big.NewInt(7)
	weakPath := x509TestIssue(t, interTemplate, interKey, weakRoot, weakKey)
	for _, tt := range []struct {
		name         string
		roots        []*x509.Certificate
		intermediate []*x509.Certificate
		want         time.Time
	}{
		{name: "short path alone", roots: []*x509.Certificate{rootA}, intermediate: []*x509.Certificate{short}, want: short.NotAfter},
		{name: "long path alone", roots: []*x509.Certificate{rootB}, intermediate: []*x509.Certificate{long}, want: leaf.NotAfter},
		{name: "short path first", roots: []*x509.Certificate{rootA, rootB}, intermediate: []*x509.Certificate{short, long}, want: leaf.NotAfter},
		{name: "long path first", roots: []*x509.Certificate{rootB, rootA}, intermediate: []*x509.Certificate{long, short}, want: leaf.NotAfter},
		{name: "longer path with weak root is ignored", roots: []*x509.Certificate{weakRoot, rootA},
			intermediate: []*x509.Certificate{weakPath, short}, want: short.NotAfter},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := x509TestVerifier(t, X509Config{}, x509TestTrust(tt.roots...))
			got, err := v.VerifyPeer(t.Context(), append([]*x509.Certificate{leaf}, tt.intermediate...))
			require.NoError(t, err)
			require.Equal(t, tt.want, got.ExpiresAt)
		})
	}
}

func TestX509VerifierRootCertificates(t *testing.T) {
	t.Parallel()
	roots := make([]*x509.Certificate, 4)
	for i := range roots {
		roots[i], _ = x509TestRoot(t, int64(i)+1)
	}
	slices.SortFunc(roots, func(a, b *x509.Certificate) int { return bytes.Compare(a.Raw, b.Raw) })
	duplicate := *roots[2] // DER deduplication must not depend on pointer identity.
	shared := []*x509.Certificate{roots[2], nil, roots[1], &duplicate}
	original := slices.Clone(shared)
	// The source hands out its own slice; RootCertificates must not change it.
	var sourceCalls atomic.Int32
	source := funcSource(func(context.Context) (Bundle, error) {
		sourceCalls.Add(1)
		return Bundle{X509Authorities: shared}, nil
	})
	stale := &jwtTestSource{source: StaticBundle(Bundle{X509Authorities: roots[3:]})}
	v := x509TestVerifier(t, X509Config{},
		Trust{TrustDomain: "z.example", Source: StaticBundle(Bundle{X509Authorities: []*x509.Certificate{&duplicate, roots[0]}})},
		Trust{TrustDomain: "failed.example", Source: UnavailableBundleSource(nil)},
		Trust{TrustDomain: "expired.example", NotAfter: x509TestTime(), Source: stale},
		Trust{TrustDomain: "a.example", Source: source},
	)
	want := []*x509.Certificate{roots[1], roots[2], roots[0]}
	for range 5 {
		got := v.RootCertificates(t.Context())
		require.True(t, slices.Equal(want, got), "hints must be sorted by domain, then DER, and deduplicated")
		got[0] = nil // The caller owns the result slice, not the source's slice or certificates.
		require.True(t, slices.Equal(original, shared), "source slice was changed")
	}
	require.EqualValues(t, 5, sourceCalls.Load())
	require.Zero(t, stale.calls.Load())
}
