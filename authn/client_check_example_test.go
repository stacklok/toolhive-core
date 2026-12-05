// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn_test

import (
	"errors"
	"fmt"
	"time"

	"github.com/stacklok/toolhive-core/authn"
)

func ExampleRequireClient() {
	const clientClaim = "cid"

	rc, err := authn.RequireClient([]string{"my-client"}, clientClaim)
	if err != nil {
		fmt.Println(err)
		return
	}

	// Tokens delegated through an act object with a sub skip the client check.
	// Other tokens, including those with a malformed act, still go through it.
	// This is safe only when the issuer alone mints act. If a client can
	// influence act, for example through token-exchange parameters, it can
	// skip the allow-list.
	skipDelegated := authn.CheckFunc(func(claims map[string]any, now time.Time) error {
		if act, ok := claims["act"].(map[string]any); ok {
			if sub, _ := act["sub"].(string); sub != "" {
				return nil
			}
		}
		return rc.Check(claims, now)
	})
	// cfg.Checks = append(cfg.Checks, skipDelegated)

	now := time.Now()
	fmt.Println(skipDelegated.Check(map[string]any{clientClaim: "my-client"}, now))

	err = skipDelegated.Check(map[string]any{clientClaim: "other"}, now)
	fmt.Println(errors.Is(err, authn.ErrClientNotAllowed))

	fmt.Println(skipDelegated.Check(map[string]any{"act": map[string]any{"sub": "agent-1"}}, now))

	// Output:
	// <nil>
	// true
	// <nil>
}
