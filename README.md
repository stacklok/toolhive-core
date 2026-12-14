# toolhive-core

[![Release][release-img]][release] [![Build Status][ci-img]][ci]
[![Coverage Status][coveralls-img]][coveralls]
[![License: Apache 2.0][license-img]][license]
[![Star on GitHub][stars-img]][stars]

The ToolHive Platform common libraries and specifications.

`toolhive-core` provides stable, well-tested Go utilities with explicit API guarantees for the ToolHive ecosystem. Projects like [toolhive](https://github.com/stacklok/toolhive), [dockyard](https://github.com/stacklok/dockyard), [toolhive-registry](https://github.com/stacklok/toolhive-registry), and [toolhive-registry-server](https://github.com/stacklok/toolhive-registry-server) depend on this library for shared functionality.

## Why toolhive-core?

The ToolHive ecosystem spans multiple Go repositories, and several of these projects need to share common utilities. Rather than having projects import internal packages from `toolhive` (which have no stability guarantees), `toolhive-core` provides:

- **Stability guarantees**: Packages follow semantic versioning with explicit API commitments
- **Clear maturity levels**: Each package is marked as Stable, Beta, or Alpha
- **Tested and documented**: All packages meet minimum quality standards before inclusion
- **Independent versioning**: Evolves on its own release cadence, decoupled from `toolhive` releases

## Available Packages

| Package | Stability | Description |
|---------|-----------|-------------|
| `audit` | Alpha | Audit event envelope and a `slog` handler middleware that routes audit records to stdout as JSON, plus an event builder that takes the actor from the request context (or from an `ActorResolver`, passed with `WithActor`) and splits events to keep each line within 16 KiB (with one best-effort exception), and a refusal limiter that bounds refusal events per actor and target and for anonymous callers; an event marked with `WithOpenEndpoint` lets the anonymous actor record a success on an endpoint that is unauthenticated by design |
| `audit/audittest` | Alpha | Conformance checker for a component's audit output |
| `cel` | Alpha | Generic CEL expression compilation and evaluation |
| `env` | Stable | Environment variable abstraction with `Reader` interface |
| `httperr` | Stable | Wrap errors with HTTP status codes |
| `logging` | Alpha | Pre-configured `*slog.Logger` factory with consistent ToolHive defaults |
| `telemetry/metrics` | Alpha | Shared OTel histogram bucket presets, label-key constants, and emitter-ownership vocabulary |
| `telemetry/reconcile` | Alpha | Unified operator reconcile metric emitter |
| `oci/skills` | Alpha | OCI artifact types, media types, and registry operations for skills |
| `oci/plugins` | Alpha | OCI artifact types, media types, and registry operations for plugins |
| `authn` | Alpha | Inbound OIDC/JWT bearer-token validation for resource servers |
| `authn/spiffe` | Alpha | SPIFFE JWT-SVID and X.509-SVID peer verification against per-trust-domain bundles, and SPIFFE ID parsing |
| `jose` | Alpha | JOSE `typ` header values and `IsJOSEType` comparison |
| `networking` | Alpha | Outbound HTTP client construction with SSRF egress policy: private-IP/link-local dial blocking, `HTTPS_PROXY`/`NO_PROXY` support (opt-in via `WithTrustedProxy` when private IPs are disallowed, with a pre-flight private-target check for proxied requests; `WithProxyResolvesTargets` leaves hostname resolution to the proxy), redirect policy, body-capped JSON fetch, endpoint/issuer URL + private-IP validation helpers, and port allocation/validation utilities |
| `postgres` | Alpha | PostgreSQL connection pool with optional cloud IAM dynamic auth |
| `redisconn` | Alpha | Lean Redis/Valkey client construction for standalone, cluster, and Sentinel deployments |
| `redisconn/aws` | Alpha | AWS ElastiCache/MemoryDB IAM credentials for `redisconn` |
| `redisconn/azure` | Alpha | Azure Entra ID credentials for `redisconn` |
| `redisconn/gcp` | Alpha | GCP Memorystore IAM credentials for `redisconn` |
| `recovery` | Beta | HTTP panic recovery middleware |
| `validation/http` | Stable | RFC 7230/8707 compliant HTTP header and URI validation |
| `validation/group` | Stable | Group name validation |

## Package Stability Levels

Each package is marked with a stability level:

| Level | Meaning | API Guarantees |
|-------|---------|----------------|
| **Stable** | Production-ready, fully supported | No breaking changes without major version bump |
| **Beta** | Feature-complete, may have minor changes | Breaking changes possible with deprecation notice |
| **Alpha** | Experimental, subject to significant changes | No stability guarantees |

## Graduation Criteria

Packages in `toolhive-core` must meet formal criteria before inclusion. This ensures that shared packages are genuinely reusable, well-tested, and not tied to the internal workings of any specific project.

### Guiding Principle

Packages must provide genuinely reusable value and be designed as reusable from the start. A package that requires knowledge of toolhive internals to use correctly is not a good candidate for graduation.

### Fast Track (Simple Packages)

For small, focused packages with minimal dependencies (e.g., `env`, `errors`, `validation`):

| Criterion | Requirement |
|-----------|-------------|
| **Production usage** | Deployed in production for ≥1 month |
| **No internal dependencies** | Cannot depend on non-graduated internal packages |
| **No global state** | No singletons, global variables for state, or `init()` side effects |
| **Test coverage** | ≥70% line coverage |
| **Documentation** | Package-level godoc |
| **Approval** | GitHub issue approved by one maintainer |

### Standard Track (Complex Packages)

For packages with external dependencies, multiple types, or broader API surface:

| Criterion | Requirement |
|-----------|-------------|
| **Production usage** | Deployed in production for ≥2 months without breaking changes |
| **API stability** | No breaking changes in the last 2 minor releases |
| **Interface design** | Uses Go interfaces for dependency injection and testability |
| **Error handling** | Returns typed errors; no panics except for programming bugs |
| **No global state** | No singletons, global variables for state, or `init()` side effects |
| **Test coverage** | ≥70% line coverage with meaningful assertions |
| **Documentation** | Package-level godoc with usage examples |
| **Linting** | Passes `golangci-lint` with project configuration |
| **Minimal dependencies** | Only essential external dependencies |
| **No circular imports** | Must not create import cycles when extracted |
| **No internal dependencies** | Cannot depend on non-graduated internal packages |
| **Stable external deps** | External dependencies must be v1.0+ or widely adopted |
| **Sponsorship** | At least one maintainer sponsors the graduation |
| **Approval** | RFC or detailed GitHub issue reviewed and approved |

### Graduation Process

1. **Proposal**: Open a GitHub issue identifying the graduation candidate and proposed track (fast/standard)
2. **Track determination**: Maintainers confirm which track applies based on package complexity
3. **Evaluation**: Assess against the relevant track's criteria
4. **Approval**: Fast track requires one maintainer approval; standard track requires RFC or detailed issue review
5. **Extraction**: Move package to `toolhive-core` with necessary adaptations
6. **Release**: Tag a new semver release of `toolhive-core`
7. **Migration**: Update consuming projects to import from `toolhive-core`

## Versioning

`toolhive-core` follows [Semantic Versioning 2.0.0](https://semver.org/):

- **Major (vX.0.0)**: Breaking API changes
- **Minor (v0.X.0)**: New features, backward-compatible
- **Patch (v0.0.X)**: Bug fixes, backward-compatible

### Releasing

All five Go modules in this repository (the root module, `redisconn`, and `redisconn/aws`, `redisconn/azure`, `redisconn/gcp`) are released together with one version, stored in the `VERSION` file.

1. Run the **Create Release PR** workflow from the Actions tab (or `gh workflow run create-release-pr.yml -f bump_type=patch`). It bumps `VERSION` and opens a `Release vX.Y.Z` PR.
2. Merge that PR. **Create Release Tag** then tags the merged commit as `vX.Y.Z`, `redisconn/vX.Y.Z`, `redisconn/aws/vX.Y.Z`, `redisconn/azure/vX.Y.Z`, and `redisconn/gcp/vX.Y.Z`, and creates the GitHub Release with generated notes.
3. Publishing the release runs the **Release** workflow, which attaches the registry JSON schemas.

Do not push release tags by hand. If a release includes a breaking change, edit the generated notes to call it out.

## License

Apache-2.0 - See [LICENSE](LICENSE) for details.

<!-- Badge links -->
<!-- prettier-ignore-start -->
[release]: https://github.com/stacklok/toolhive-core/releases/latest
[release-img]: https://img.shields.io/github/v/release/stacklok/toolhive-core
[ci]: https://github.com/stacklok/toolhive-core/actions/workflows/ci.yml
[ci-img]: https://github.com/stacklok/toolhive-core/actions/workflows/ci.yml/badge.svg
[coveralls]: https://coveralls.io/github/stacklok/toolhive-core
[coveralls-img]: https://coveralls.io/repos/github/stacklok/toolhive-core/badge.svg
[license]: https://opensource.org/licenses/Apache-2.0
[license-img]: https://img.shields.io/badge/License-Apache%202.0-blue.svg
[stars]: https://github.com/stacklok/toolhive-core/stargazers
[stars-img]: https://img.shields.io/github/stars/stacklok/toolhive-core?style=social
<!-- prettier-ignore-end -->

<!-- markdownlint-disable-file first-line-heading no-inline-html no-emphasis-as-heading -->
