// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

/*
Package providers composes OpenTelemetry tracer and meter providers from a
declarative Config, with OTLP HTTP and Prometheus exporters.

[NewCompositeProvider] builds the tracer/meter pair for a service in one
call: OTLP tracing and/or metrics when an endpoint is configured, a
Prometheus scrape endpoint when enabled, or no-ops when neither is. The
strategy selector in providers_strategy.go decides which exporters to wire
based on the Config, so callers get a single composite to hand to their
instrumentation and a single Shutdown to call on exit.

# Service instance identity

By default, each call to [NewCompositeProvider] generates a new
service.instance.id. The ID is shared by the composite's telemetry providers
and stays fixed for the lifetime of that composite, not across reconstructions
or process restarts. A custom service.instance.id supplied via
[WithCustomAttributes] overrides the generated ID, and a service.instance.id in
OTEL_RESOURCE_ATTRIBUTES overrides both. Configured service name and version
still apply; OTEL_SERVICE_NAME can override the configured name.

To supply your own ID, give each replica a distinct value. For example, if the
deployment sets REPLICA_ID to a unique ID for each replica, set this before
starting the service:

	export OTEL_RESOURCE_ATTRIBUTES="service.instance.id=${REPLICA_ID}"

This package is Alpha stability. The API may change significantly before
reaching stable status in v1.0.0.
*/
package providers
