# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

toolhive-core is a shared Go library providing stable, well-tested utilities for the ToolHive ecosystem. It serves as a common dependency for toolhive, dockyard, toolhive-registry, and toolhive-registry-server projects.

## Build and Development Commands

This project uses [Task](https://taskfile.dev/) for automation:

```bash
task              # Run all checks (lint + test)
task lint         # Run golangci-lint and go vet
task test         # Run tests with race detection
```

Run a single test:
```bash
go test -race -run TestFunctionName ./path/to/package
```

Other commands:
```bash
task lint-fix      # Auto-fix linting issues
task test-coverage # Run tests with coverage report
task gen           # Generate mocks using mockgen
task tidy          # go mod tidy && go mod verify
task license-check # Verify SPDX license headers
task license-fix   # Add missing license headers
```

## Development Workflow

1. Implement changes with tests (≥70% coverage)
2. Run `task` to verify lint + tests pass
3. If adding mocks: add `//go:generate` directive, run `task gen`
4. Run `task license-check` before committing

## Boundaries

### Never
- Remove or skip existing tests
- Change exported interface signatures without discussion
- Modify `go.mod` dependencies without being asked

### Ask First
- Adding new packages (need to consider stability track)
- Adding new dependencies
- Changes to error codes in `httperr`

### Always
- Run `task` before considering work complete
- Include table-driven tests for new functions
- Use interface-based design for new packages (see `env.Reader` pattern)

## Architecture

### Package Design Principles

1. **Interface-based design** - Public APIs expose interfaces for testability and mock generation
2. **Dependency injection** - Enables mocking (see `env.Reader` interface pattern)
3. **Error wrapping** - Uses Go 1.13+ error wrapping compatible with `errors.Is()` and `errors.As()`
4. **Security-first validation** - All validators check for injection attacks (CRLF, control chars) and enforce length limits

### Current Packages

| Package | Purpose |
|---------|---------|
| `audit` | Audit event envelope (`AuditEvent`, `LevelAudit`); `HandlerMiddleware`, a `slog` handler middleware that routes audit records to stdout as JSON behind an enable gate and counts failed writes; `Actor` in context (or from an `ActorResolver`, passed with `WithActor`), `Actor.Valid`, and `ContextActorResolver`; `EventBuilder`, which builds events with the actor from context, bounded change detail, and continuation events that keep each line within 16 KiB (one best-effort event can exceed it when fields the builder never cuts are too large); `NewRefusal` and `RefusalLimiter`, which bound refusal events to one per authenticated actor, type, reason and target per minute plus a summary, and anonymous events to 100 lines per minute with an overflow summary, counting every refusal; `WithOpenEndpoint`, which marks an event on an endpoint unauthenticated by design so the anonymous actor may also record a success, which the limiter writes unbounded (Alpha) |
| `audit/audittest` | Conformance checker that tests a component's audit output lines against the audit rules (Alpha) |
| `cel` | Generic CEL expression compilation and evaluation (Alpha) |
| `config` | Embeddable `BaseConfig` (service name, log level) + strict YAML loader; consumers embed and extend with their own fields (Alpha) |
| `env` | Environment variable abstraction with `Reader` interface for testable code |
| `httperr` | Wrap errors with HTTP status codes; use `WithCode()`, `Code()`, `New()` |
| `logging` | Pre-configured `*slog.Logger` factory with consistent ToolHive defaults (Alpha) |
| `mcpcompat/mcp` | Drop-in shim for `mark3labs/mcp-go/mcp` data types; re-exports via aliases, backed by go-sdk elsewhere (Alpha) |
| `mcpcompat/client` | Drop-in shim for `mark3labs/mcp-go/client` (+ `client/transport`) reimplemented on the official go-sdk (Alpha) |
| `mcpcompat/server` | Drop-in shim for `mark3labs/mcp-go/server` reimplemented on the official go-sdk (Alpha) |
| `networking` | Outbound HTTP client construction with SSRF egress policy: private-IP/link-local dial blocking, `HTTPS_PROXY`/`NO_PROXY` support (opt-in via `WithTrustedProxy` when private IPs are disallowed, with a pre-flight private-target check for proxied requests; `WithProxyResolvesTargets` leaves hostname resolution to the proxy), redirect policy, body-capped JSON fetch, endpoint/issuer URL + private-IP validation helpers, and port allocation/validation utilities (Alpha) |
| `telemetry/metrics` | Shared OTel histogram bucket presets, label-key constants, and emitter-ownership vocabulary (Alpha) |
| `telemetry/reconcile` | Unified operator reconcile metric emitter (Alpha) |
| `oci/artifact` | Artifact-agnostic OCI tar/gzip/extraction/platform primitives shared by oci/skills and oci/plugins (Alpha) |
| `oci/skills` | OCI artifact types, media types, and registry operations for ToolHive skills (Alpha) |
| `oci/plugins` | OCI artifact types, media types, and registry operations for ToolHive plugins (Alpha) |
| `postgres` | PostgreSQL connection pool with optional AWS RDS IAM dynamic auth (Alpha) |
| `redisconn` | Redis/Valkey client construction (standalone/cluster/sentinel); separate nested module (Alpha) |
| `redisconn/aws`, `redisconn/azure`, `redisconn/gcp` | AWS ElastiCache/MemoryDB IAM, Azure Entra ID, and GCP Memorystore IAM credentials for `redisconn`; each a separate nested module (Alpha) |
| `recovery` | HTTP panic recovery middleware (Beta) |
| `jose` | JOSE `typ` header values and `IsJOSEType` comparison, stdlib only (Alpha) |
| `validation/http` | RFC 7230/8707 compliant HTTP header and URI validation |
| `validation/group` | Group name validation (lowercase alphanumeric, underscore, dash, space) |
| `registry/types` | Skill/Server/Plugin catalog types + JSON-schema validation (Alpha) |
| `authn` | Inbound OIDC/JWT bearer-token validation for resource servers; `ParseKeySet` parses a JWKS document into `[]PublicKey` for `KeyProvider` under the same acceptance rules as fetched JWKS; `InsufficientScopeError` constructs a 403 `CodeInsufficientScope` `*Error` carrying required scopes; `TrustSet.RetryUnavailable` and opt-in `WithUnavailableRetry` retry unavailable placeholder trusts in place without disturbing healthy trusts; `Principal.RawClaim` returns the exact verified bytes of a top-level claim; `Challenge` builds RFC 6750 `WWW-Authenticate` challenges with RFC 9728 `resource_metadata` and writes error responses, and `NewResourceMetadataHandler` serves RFC 9728 protected-resource metadata; `RequireClient` builds a `ClientCheck` that allows only named clients, read from `client_id`/`cid` or chosen claims, and `ClientCheck.ClientID` reads the client; `ExpiredTokenAdmission` is opt-in and marks admitted principals with `AdmittedAfterExpiry`; `Config.SubjectFallbackClaims` is opt-in and selects a subject from ordered fallback claims when `sub` is absent, recording the matched claim in `Principal.SubjectClaim`; `Principal.Verification` reports how a token was verified: the key source (`KeySource`: `jwks` or `provider`), the configured-first matched audience, and whether the issuer was enforced; `Principal.Method` reports how a principal authenticated (`AuthMethod`), and `TrustRef.TrustDomain` carries a SPIFFE trust domain; `Principal.Expiry` returns the verified `exp` with fractional seconds; `Verifier` is the interface `TrustSet` and `spiffe.JWTVerifier` share (Alpha) |
| `authn/spiffe` | SPIFFE JWT-SVID verification against per-trust-domain bundles: `JWTVerifier` routes by the trust domain in `sub` and verifies with that domain's `BundleSource` (`StaticBundle`, `UnavailableBundleSource`, `ErrBundleStale`); `X509Verifier` verifies X.509-SVID peer chains for client authentication (strict leaf profile by default, `X509Config.RelaxedLeafProfile` for §5.2 only), returns `PeerResult` with the chain expiry, and serves `RootCertificates` as TLS `ClientCAs` hints; `Trust` carries audiences, `NotAfter` and a host-binding `Tag`; `FileBundle`/`NewFileBundle` loads a SPIFFE bundle file and polls for reloads with sequence rollback protection and freshness bounds returning `ErrBundleStale` (`WithReloadObserver` reports `ReloadEvent`s; call `Close`); `ParseID`/`ParseWorkloadID`/`ValidateTrustDomain` parse SPIFFE IDs strictly (Alpha) |
| `container/verifier` | Sigstore verification of OCI artifacts: online server verification + bundle retrieval, offline/key verify, identity extraction (Alpha) |

### Mock Generation

Mocks are generated using `go.uber.org/mock`. Add `//go:generate` directives in source files, then run `task gen`.

## Code Quality Notes

- **Test coverage**: ≥70% required for package graduation
- **License headers**: Run `task license-check` before committing to verify SPDX headers

## Stability Guarantees

Packages follow graduation tracks:
- **Stable**: Production-ready, semantic versioning applies
- **Beta**: API may change with deprecation notices
- **Alpha**: Experimental, breaking changes possible
