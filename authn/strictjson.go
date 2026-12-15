// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"fmt"

	"github.com/stacklok/toolhive-core/authn/internal/jwtpeek"
)

func decodeJWTJSON(segment, name string) ([]byte, *Error) {
	raw, jwtShaped, err := jwtpeek.DecodeStrictSegment(segment)
	if err != nil {
		return nil, &Error{Code: CodeInvalidToken, Reason: ReasonMalformed, notOpaque: jwtShaped,
			err: fmt.Errorf("invalid %s segment: %w", name, err)}
	}
	return raw, nil
}
