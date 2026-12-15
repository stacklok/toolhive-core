// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import "context"

// Verifier authenticates a raw credential and returns the verified Principal.
// TrustSet and the SPIFFE JWT verifier in authn/spiffe implement it, so a
// caller can hold either, or try several in turn.
//
// A verifier that does not recognize the credential's issuer or trust domain
// returns an *Error with ReasonUnknownIssuer or ReasonUnknownTrustDomain
// without trying any key; a caller may pass such a credential to another
// verifier. Any other error is final for that credential.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Principal, error)
}

var _ Verifier = (*TrustSet)(nil)
