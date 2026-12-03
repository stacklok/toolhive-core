// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audittest_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
)

// TestConformance_RefusalLimiterOutput checks that the refusal events a
// RefusalLimiter writes, its key summaries and its anonymous overflow
// summary all conform, the summaries with no request id.
func TestConformance_RefusalLimiterOutput(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(audit.HandlerMiddleware(audit.WithWriter(&buf))(slog.NewTextHandler(io.Discard, nil)))
		builder := audit.NewEventBuilder("example-service")
		limiter := audit.NewRefusalLimiter(logger, "example-service")

		user := audit.ContextWithActor(context.Background(), audit.NewUserActor("u-1", "https://issuer.example.com"))
		user = audit.ContextWithRequestID(user, "req-1")
		target := audit.Target{Type: "widget", ID: "w-1"}
		for range 3 {
			events, err := builder.NewRefusal(user, "widgets.widget.delete", target, audit.WithReason("forbidden"))
			require.NoError(t, err)
			limiter.LogEvents(user, events)
		}
		for i := range audit.AnonymousRefusalBudget + 5 {
			anon := audit.ContextWithActor(context.Background(), audit.NewAnonymousActor(
				audit.WithActorIssuer(fmt.Sprintf("https://issuer-%d.example.com", i))))
			anon = audit.ContextWithRequestID(anon, fmt.Sprintf("req-anon-%d", i))
			events, err := builder.NewRefusal(anon, "auth.token.verify", audit.Target{Type: "token"},
				audit.WithReason("invalid_token"))
			require.NoError(t, err)
			limiter.LogEvents(anon, events)
		}

		time.Sleep(audit.RefusalWindow)
		synctest.Wait()
		require.NoError(t, limiter.Close())

		output := buf.Bytes()
		assert.Contains(t, string(output), audit.RefusalOverflowEventType)
		assert.Equal(t, 1+(audit.AnonymousRefusalBudget-1)+2, bytes.Count(output, []byte("\n")),
			"one user refusal, the anonymous budget's events, the key summary and the overflow summary")
		audittest.NewChecker().AssertConforms(t, output)
	})
}
