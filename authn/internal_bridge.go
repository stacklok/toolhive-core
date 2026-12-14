// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"time"

	"github.com/stacklok/toolhive-core/authn/internal/authnint"
)

func init() {
	authnint.NewIssuerlessValidator = func(cfg any) (any, error) {
		v, err := newValidator(context.Background(), nil, cfg.(Config), true)
		if err != nil {
			return nil, err
		}
		return v, nil
	}
	authnint.ValidateAt = func(ctx context.Context, validator any, token string, now time.Time) (any, error) {
		return validator.(*Validator).validateAt(ctx, token, now)
	}
	authnint.StampMethod = func(principal any, method string) {
		principal.(*Principal).method = AuthMethod(method)
	}
	authnint.NewError = func(code, reason string, notOpaque bool, err error) error {
		return &Error{Code: Code(code), Reason: Reason(reason), notOpaque: notOpaque, err: err}
	}
}
