// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ContextActorResolver must satisfy ActorResolver.
var _ ActorResolver = ContextActorResolver

func TestActorFromContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		ctx      context.Context
		wantOK   bool
		wantKind PrincipalKind
		wantID   string
	}{
		{name: "none", ctx: context.Background()},
		{name: "zero actor", ctx: ContextWithActor(context.Background(), Actor{})},
		{name: "unknown kind", ctx: ContextWithActor(context.Background(), Actor{kind: "robot", userID: "r"})},
		{name: "service account without id", ctx: ContextWithActor(context.Background(), NewServiceAccountActor(""))},
		{name: "scim issuer without id", ctx: ContextWithActor(context.Background(), NewSCIMIssuerActor("", "fp"))},
		{
			name:     "user",
			ctx:      ContextWithActor(context.Background(), NewUserActor(testUserID, testIssuer)),
			wantOK:   true,
			wantKind: PrincipalKindUser,
			wantID:   testUserID,
		},
		{
			name:     "anonymous",
			ctx:      ContextWithActor(context.Background(), NewAnonymousActor()),
			wantOK:   true,
			wantKind: PrincipalKindAnonymous,
		},
		{
			name: "latest actor wins",
			ctx: ContextWithActor(
				ContextWithActor(context.Background(), NewUserActor(testUserID, testIssuer)),
				NewSystemActor("jobs.cleanup")),
			wantOK:   true,
			wantKind: PrincipalKindSystem,
			wantID:   "jobs.cleanup",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, ok := ActorFromContext(tt.ctx)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantKind, a.Kind())
			assert.Equal(t, tt.wantID, a.UserID())
		})
	}
}

func TestRequestIDFromContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		ctx    context.Context
		want   string
		wantOK bool
	}{
		{name: "none", ctx: context.Background()},
		{name: "empty", ctx: ContextWithRequestID(context.Background(), "")},
		{name: "set", ctx: ContextWithRequestID(context.Background(), "req-1"), want: "req-1", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := RequestIDFromContext(tt.ctx)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

// actorValidityCase is an actor and whether it is valid. TestActorValid and
// TestContextActorResolver share the cases, so the resolver, the context and
// the builder are held to the same rule.
type actorValidityCase struct {
	name  string
	actor Actor
	valid bool
}

func actorValidityCases() []actorValidityCase {
	return []actorValidityCase{
		{name: "valid user actor", actor: NewUserActor(testUserID, testIssuer, WithActorClientID("c-1")), valid: true},
		{name: "valid service account actor", actor: NewServiceAccountActor("sa-1"), valid: true},
		{name: "valid SCIM issuer actor", actor: NewSCIMIssuerActor("scim-1", "fp"), valid: true},
		{name: "valid system actor", actor: NewSystemActor("jobs.cleanup"), valid: true},
		{name: "valid anonymous actor", actor: NewAnonymousActor(WithActorIssuer(testIssuer)), valid: true},
		{name: "the zero Actor", actor: Actor{}},
		{name: "an unknown principal kind", actor: Actor{kind: "robot", userID: "r"}},
		{name: "a user actor with no user id", actor: NewUserActor("", testIssuer)},
		{name: "a service account actor with no id", actor: NewServiceAccountActor("")},
		{name: "a SCIM issuer actor with no id", actor: NewSCIMIssuerActor("", "fp")},
		{name: "a system actor with no runnable", actor: NewSystemActor("")},
	}
}

func TestContextActorResolver(t *testing.T) {
	t.Parallel()

	t.Run("context without an actor", func(t *testing.T) {
		t.Parallel()
		got, ok := ContextActorResolver(context.Background())
		assert.False(t, ok)
		assert.Equal(t, Actor{}, got)
	})
	for _, tt := range actorValidityCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := ContextActorResolver(ContextWithActor(context.Background(), tt.actor))
			assert.Equal(t, tt.valid, ok)
			if tt.valid {
				assert.Equal(t, tt.actor, got, "returns the stored actor")
			} else {
				assert.Equal(t, Actor{}, got, "returns the zero Actor")
			}
		})
	}
}

// TestActorValid checks Actor.Valid and that the two places that apply the
// rule, ActorFromContext and NewEvent with WithActor, agree with it on every
// case.
func TestActorValid(t *testing.T) {
	t.Parallel()

	b, _ := newTestBuilder(t)
	for _, tt := range actorValidityCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.valid, tt.actor.Valid())

			_, ok := ActorFromContext(ContextWithActor(context.Background(), tt.actor))
			assert.Equal(t, tt.valid, ok, "ActorFromContext agrees with Valid")

			// OutcomeDenied is allowed for every principal kind, so only the
			// actor decides whether the event is built.
			_, err := b.NewEvent(context.Background(), testType, testTarget, OutcomeDenied, WithActor(tt.actor))
			if tt.valid {
				require.NoError(t, err, "NewEvent with WithActor agrees with Valid")
			} else {
				require.ErrorIs(t, err, ErrNoActor, "NewEvent with WithActor agrees with Valid")
			}
		})
	}
}
