// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authnint exposes verifier hooks to authn subpackages without an import cycle.
// Package authn registers them during initialization; callers must import authn.
package authnint

import (
	"context"
	"time"
)

var (
	// NewIssuerlessValidator takes an authn.Config and builds a ProviderOnly
	// *authn.Validator that skips the iss claim check.
	NewIssuerlessValidator func(cfg any) (any, error)
	// ValidateAt runs an *authn.Validator with a caller-supplied clock reading
	// and returns an authn.Principal and an error.
	ValidateAt func(ctx context.Context, validator any, token string, now time.Time) (any, error)
	// StampMethod sets the unexported authentication method on an *authn.Principal.
	StampMethod func(principal any, method string)
	// NewError constructs an *authn.Error with explicit notOpaque control.
	NewError func(code, reason string, notOpaque bool, err error) error
)
