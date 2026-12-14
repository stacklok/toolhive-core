// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import "context"

// PrincipalKind classifies the actor of an audit event. It is written to the
// event's subjects under [SubjectKeyPrincipalKind].
type PrincipalKind string

// The principal kinds. Each has its own [Actor] constructor.
const (
	// PrincipalKindUser is a human caller authenticated by a token issuer.
	PrincipalKindUser PrincipalKind = "user"
	// PrincipalKindServiceAccount is a non-human caller with its own identity.
	PrincipalKindServiceAccount PrincipalKind = "service_account"
	// PrincipalKindSCIMIssuer is a SCIM provisioning client authenticated by a
	// static bearer token.
	PrincipalKindSCIMIssuer PrincipalKind = "scim_issuer"
	// PrincipalKindSystem is work that no caller started, such as a
	// boot-time job. Its user id is the fixed name of the runnable.
	PrincipalKindSystem PrincipalKind = "system"
	// PrincipalKindAnonymous marks a caller nobody verified, so the event has
	// no user id. It records either an authentication refusal, with the
	// outcome denied or error, or a successful action on an endpoint that is
	// unauthenticated by design, such as OAuth dynamic client registration,
	// on an event built with [WithOpenEndpoint].
	PrincipalKindAnonymous PrincipalKind = "anonymous"
)

// Subject keys that, with [SubjectKeyUser], [SubjectKeyUserID],
// [SubjectKeyClientName] and [SubjectKeyClientVersion], make up the actor in
// an event's subjects. The event builder writes them only from the [Actor];
// a [SubjectEnricher] can never set them.
const (
	// SubjectKeyPrincipalKind is the key for the actor's [PrincipalKind].
	SubjectKeyPrincipalKind = "principal_kind"
	// SubjectKeyIssuer is the key for the verified token issuer, or the SCIM
	// issuer id.
	SubjectKeyIssuer = "issuer"
	// SubjectKeyClientID is the key for the OAuth client the token was issued to.
	SubjectKeyClientID = "client_id"
	// SubjectKeyTokenFingerprint is the key for a keyed fingerprint of a static
	// bearer token. Never the token itself.
	SubjectKeyTokenFingerprint = "token_fingerprint"
)

// contractSubjectKeys are the subject keys the event builder writes from the
// [Actor]. A subject enricher can never set one of them.
var contractSubjectKeys = map[string]struct{}{
	SubjectKeyUserID:           {},
	SubjectKeyPrincipalKind:    {},
	SubjectKeyUser:             {},
	SubjectKeyIssuer:           {},
	SubjectKeyClientID:         {},
	SubjectKeyClientName:       {},
	SubjectKeyClientVersion:    {},
	SubjectKeyTokenFingerprint: {},
}

// Actor is the verified caller of an audited action, or, for an
// authentication refusal or an action on an endpoint open by design, the
// anonymous actor ([NewAnonymousActor]) that stands for a caller nobody
// verified. The authentication
// middleware that verifies a caller stores one Actor in the request context
// with [ContextWithActor], and the [EventBuilder] writes every actor key of
// the event's subjects from it, so call sites never pass the actor.
//
// Build an Actor with the constructor for its principal kind. The zero Actor
// is not valid and is treated as no actor.
type Actor struct {
	kind             PrincipalKind
	userID           string
	issuer           string
	displayName      string
	clientID         string
	clientName       string
	clientVersion    string
	tokenFingerprint string
}

// ActorOption sets an optional field of an [Actor]. Every ActorOption is
// named WithActor..., which sets them apart from the builder's and the
// handler middleware's options.
type ActorOption func(*Actor)

// WithActorIssuer sets the verified token issuer. The user and SCIM issuer
// constructors already set it.
func WithActorIssuer(issuer string) ActorOption {
	return func(a *Actor) { a.issuer = issuer }
}

// WithActorDisplayName sets a display name for the actor. It is informational
// and must never be used to match an actor; use the user id for that.
func WithActorDisplayName(name string) ActorOption {
	return func(a *Actor) { a.displayName = name }
}

// WithActorClientID sets the OAuth client the caller's token was issued to.
func WithActorClientID(clientID string) ActorOption {
	return func(a *Actor) { a.clientID = clientID }
}

// WithActorClientInfo sets the name and version of the client software the
// caller used, such as an MCP client.
func WithActorClientInfo(name, version string) ActorOption {
	return func(a *Actor) {
		a.clientName = name
		a.clientVersion = version
	}
}

// WithActorTokenFingerprint sets a keyed fingerprint (for example
// HMAC-SHA-256 under a key the service holds) of the static bearer token the
// caller presented. Pass a fingerprint, never the token: an unkeyed hash of
// a weak token can be reversed offline by anyone who can read the audit
// trail.
func WithActorTokenFingerprint(fingerprint string) ActorOption {
	return func(a *Actor) { a.tokenFingerprint = fingerprint }
}

func newActor(kind PrincipalKind, userID string, opts []ActorOption) Actor {
	a := Actor{kind: kind, userID: userID}
	for _, opt := range opts {
		opt(&a)
	}
	return a
}

// NewUserActor returns a human actor. userID is the stable principal id the
// issuer assigns to the person, not a mutable attribute such as an email, so
// the audit trail still answers "what did this person do" after a rename.
// issuer wins over a [WithActorIssuer] option.
func NewUserActor(userID, issuer string, opts ...ActorOption) Actor {
	a := newActor(PrincipalKindUser, userID, opts)
	a.issuer = issuer
	return a
}

// NewServiceAccountActor returns a non-human actor identified by its stable id.
func NewServiceAccountActor(id string, opts ...ActorOption) Actor {
	return newActor(PrincipalKindServiceAccount, id, opts)
}

// NewSCIMIssuerActor returns a SCIM provisioning client. The issuer id is both
// its user id and its issuer. tokenFingerprint is a keyed fingerprint of the
// bearer token it presented; see [WithActorTokenFingerprint]. Both win over
// a [WithActorIssuer] or [WithActorTokenFingerprint] option, so the issuer
// always equals the user id.
func NewSCIMIssuerActor(issuerID, tokenFingerprint string, opts ...ActorOption) Actor {
	a := newActor(PrincipalKindSCIMIssuer, issuerID, opts)
	a.issuer = issuerID
	a.tokenFingerprint = tokenFingerprint
	return a
}

// NewSystemActor returns the actor for work that no caller started, such as a
// boot-time job. runnable is the fixed name of that work, for example
// "jobs.cleanup". Only such work should build a system actor, never a request
// handler.
func NewSystemActor(runnable string, opts ...ActorOption) Actor {
	return newActor(PrincipalKindSystem, runnable, opts)
}

// NewAnonymousActor returns the actor for a caller nobody verified. It has no
// user id, and it records one of two cases:
//
//   - An authentication refusal. The event's outcome is [OutcomeDenied] or,
//     when the service failed before it could verify the caller,
//     [OutcomeError].
//   - An action on an endpoint that is unauthenticated by design, such as
//     OAuth dynamic client registration (RFC 7591). The event is built with
//     [WithOpenEndpoint], and its outcome may also be [OutcomeSuccess].
//
// The builder refuses an anonymous event with any other outcome, or a success
// without [WithOpenEndpoint], with [ErrAnonymousInvalidOutcome]. Only an
// authentication refusal path or the handler of an open endpoint should build
// one. The options may still record what the caller presented, such as the
// issuer or a token fingerprint.
func NewAnonymousActor(opts ...ActorOption) Actor {
	return newActor(PrincipalKindAnonymous, "", opts)
}

// Kind returns the actor's principal kind, or "" for the zero Actor.
func (a Actor) Kind() PrincipalKind {
	return a.kind
}

// UserID returns the actor's user id, which is empty for an anonymous actor.
func (a Actor) UserID() string {
	return a.userID
}

// Valid reports whether a is a well-formed actor: a known principal kind, and
// a user id for every kind except anonymous. Every [Actor] constructor
// returns a valid actor when given a non-empty id; the zero Actor is not
// valid.
//
// Valid means well-formed only. It does not mean the caller was verified or
// authenticated: an [ActorResolver] or an authentication refusal path can
// build a valid actor, such as a [NewAnonymousActor], for a caller nobody
// verified. [ActorFromContext] and [WithActor] apply the same rule.
func (a Actor) Valid() bool {
	switch a.kind {
	case PrincipalKindAnonymous:
		return true
	case PrincipalKindUser, PrincipalKindServiceAccount, PrincipalKindSCIMIssuer, PrincipalKindSystem:
		return a.userID != ""
	default:
		return false
	}
}

// subjects returns the actor's subject keys, uncapped. Empty optional fields
// are omitted.
func (a Actor) subjects() map[string]string {
	s := map[string]string{SubjectKeyPrincipalKind: string(a.kind)}
	set := func(key, value string) {
		if value != "" {
			s[key] = value
		}
	}
	if a.kind != PrincipalKindAnonymous {
		set(SubjectKeyUserID, a.userID)
	}
	set(SubjectKeyIssuer, a.issuer)
	set(SubjectKeyUser, a.displayName)
	set(SubjectKeyClientID, a.clientID)
	set(SubjectKeyClientName, a.clientName)
	set(SubjectKeyClientVersion, a.clientVersion)
	set(SubjectKeyTokenFingerprint, a.tokenFingerprint)
	return s
}

type actorContextKey struct{}

type requestIDContextKey struct{}

// ContextWithActor returns a copy of ctx that carries actor. The
// authentication middleware calls it once it has verified the caller, and a
// runnable calls it with a [NewSystemActor] before it writes.
func ContextWithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

// ActorFromContext returns the actor stored by [ContextWithActor]. It reports
// false when ctx carries no actor, or carries one that is not valid (the zero
// Actor, or a non-anonymous actor with no user id).
func ActorFromContext(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorContextKey{}).(Actor)
	if !ok || !a.Valid() {
		return Actor{}, false
	}
	return a, true
}

// ActorResolver returns the actor for the request ctx belongs to, and false
// when there is none; the Actor is ignored when the result is false. A
// component calls its resolver and passes the result to the builder with
// [WithActor]. Core never calls a resolver. It is the seam for a component
// whose event-building code runs where the request's context does not carry
// the actor, such as audit middleware that wraps authentication.
//
// A resolver keeps this contract:
//
//   - It returns a user, service account or SCIM issuer actor only for a
//     caller the component itself verified. It never builds one from a value
//     the client sent, such as an unverified token claim or a request header.
//   - It returns false when there is no actor, and never returns with true an
//     actor that is not [Actor.Valid].
//   - On the request path it never returns a [NewSystemActor].
//   - The anonymous actor ([NewAnonymousActor]) is the only unverified actor
//     it may return, and only once the component's own authentication has
//     already refused the request. The event's outcome is then necessarily
//     [OutcomeDenied] or [OutcomeError]. For any other caller it cannot name,
//     it reports false. The handler of an endpoint open by design does not go
//     through a resolver for its successful events: it passes
//     [NewAnonymousActor] with [WithActor] and marks the event with
//     [WithOpenEndpoint].
//   - It runs on the request path, so it is fast, does not block, and is safe
//     for concurrent use.
//
// A true result means only that the actor is well-formed ([Actor.Valid]).
type ActorResolver func(ctx context.Context) (Actor, bool)

// ContextActorResolver is the [ActorResolver] that returns [ActorFromContext].
// It is the resolver to use, for example as the default for code that takes
// an ActorResolver setting, when the actor is already in the context: the
// component's authentication middleware wraps the code that builds events and
// stored the actor with [ContextWithActor].
//
// It applies no policy of its own. It returns whatever valid actor was
// stored, including a system or anonymous actor, so the code that stores the
// actor is the one that keeps the resolver contract.
func ContextActorResolver(ctx context.Context) (Actor, bool) {
	return ActorFromContext(ctx)
}

// ContextWithRequestID returns a copy of ctx that carries the request id. The
// component generates the id when the request arrives; it must never reuse an
// id the client sent, because a client can choose it. The [EventBuilder]
// copies it to metadata.extra.request_id.
func ContextWithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDContextKey{}, requestID)
}

// RequestIDFromContext returns the request id stored by
// [ContextWithRequestID]. It reports false when there is none or it is empty.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(requestIDContextKey{}).(string)
	if !ok || id == "" {
		return "", false
	}
	return id, true
}
