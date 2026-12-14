// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package spiffe provides building blocks for authenticating SPIFFE workload
// identities. Each trust domain has its own verification bundle; authorities
// for one domain must never be used to verify an identity in another domain.
// Bearer JWT-SVIDs and peer X.509-SVIDs are separate verification paths, with
// separate authorities even when they share a bundle.
//
// A BundleSource supplies the current bundle for one trust domain. Hosts that
// maintain snapshots from a database or directory can implement the one-method
// interface directly. Verifiers do not run background goroutines; the host or
// source is responsible for refreshing trust data and managing its lifecycle.
// FileBundle is a ready-made BundleSource that loads a bundle from a file and
// reloads it in a background goroutine; it must be closed with Close.
//
// Principal.Trust.Tag is a host-binding hook: it carries the configured
// Trust.Tag unchanged so consumers can bind the verified identity to their
// own tenant or host configuration. Consumers are responsible for setting or
// checking act.iss when using actor claims and for enforcing their authorization
// policy.
//
// # Identity of a verified JWT-SVID
//
// A verified principal's identity is Principal.Subject (the SPIFFE ID) together
// with Principal.Trust (the trust whose bundle verified it). The verifier
// clears Principal.Issuer, Scopes, Name and Verification: nothing checks
// issuer, scope or name for a JWT-SVID, and the internal bundle key provider
// is not Config.KeyProvider so KeySourceProvider must not be reported.
// Principal.Claims and Principal.RawClaim still return every claim
// as signed, including iss, scope, scp and name: these are statements by a
// signer in the trust domain, not checked against any issuer or policy. Do not
// key identity on iss or authorize on scope for a SPIFFE principal.
//
// # Identity of a verified X.509-SVID
//
// X509Verifier.VerifyPeer returns a PeerResult. Its Principal carries the
// SPIFFE ID from the leaf's single URI SAN in Subject, the selecting trust in
// Trust, and MethodSPIFFEX509 from Method; Issuer, Claims and Scopes are nil.
// PeerResult.ExpiresAt is the certificate expiry to bound any derived
// credential: the earliest NotAfter in the verified chain.
//
// By default the verifier enforces the leaf issuance rules of X.509-SVID §4
// as well as the validation rules of §5.2. X509Config.RelaxedLeafProfile
// enforces only §5.2, as go-spiffe does. Peer chains are capped at 16
// certificates by default regardless of leaf profile (configurable via
// X509Config.MaxChainLength).
//
// # Deliberate deviations from the SPIFFE specifications
//
// The JWT verifier is stricter than the specifications in these ways. Each
// matches go-spiffe or SPIRE behaviour, or follows a specification
// recommendation as a default:
//
//   - The JOSE header must carry a non-empty kid, although JWT-SVID §2.2 makes
//     it optional. Bundle keys must have a kid (§6.1), and selecting a key
//     without one would be ambiguous during key rotation.
//   - A JWT-SVID must carry exactly one audience unless
//     JWTConfig.AllowMultipleAudiences is set.
//   - The header may contain only alg, kid and typ. JWT-SVID §2 forbids
//     issuers from adding other members; the verifier enforces it.
//   - The spiffe:// scheme and the trust domain must be lowercase, although
//     SPIFFE-ID §2.4 treats them as case-insensitive.
//   - Only RS, PS and ES algorithms (256, 384, 512) are supported; the ML-DSA
//     algorithms in the current specification are not.
//
// The X.509 verifier is stricter than go-spiffe in these ways:
//
//   - Every certificate in the chain must allow clientAuth; go-spiffe accepts
//     any extended key usage.
//   - Every RSA key in a chain, the root included, must be at least 2048 bits.
//   - Only bundle entries that are CA certificates anchor a chain, so a bundle
//     cannot pin a leaf.
//   - The URI SAN is read as encoded, so an uppercase SPIFFE:// scheme is
//     rejected rather than normalized.
package spiffe
