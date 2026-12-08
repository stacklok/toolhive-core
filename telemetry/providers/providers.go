// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package providers contains telemetry provider implementations and builder logic
package providers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	lognoop "go.opentelemetry.io/otel/log/noop"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.21.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// Config holds the telemetry configuration for all providers.
// It contains service information, OTLP settings, and Prometheus configuration.
type Config struct {
	// Service information
	ServiceName    string // ServiceName identifies the service for telemetry data
	ServiceVersion string // ServiceVersion identifies the service version for telemetry data

	// OTLP configuration
	OTLPEndpoint   string            // OTLPEndpoint is the OTLP collector endpoint (e.g., "localhost:4318")
	Headers        map[string]string // Headers are additional headers to send with OTLP requests
	Insecure       bool              // Insecure enables insecure transport (no TLS) for OTLP
	TracingEnabled bool              // TracingEnabled controls whether tracing is enabled for OTLP
	MetricsEnabled bool              // MetricsEnabled controls whether metrics are enabled for OTLP
	LoggingEnabled bool              // LoggingEnabled controls whether logging is enabled for OTLP
	SamplingRate   float64           // SamplingRate controls trace sampling (0.0 to 1.0)

	// ExportTimeout bounds a single export for every OTLP signal — traces,
	// metrics and logs — covering both the exporter and the processor or reader
	// driving it. Zero means the OTel environment variables for the signal, and
	// otlp.DefaultExportTimeout when those are unset too.
	//
	// Setting it wins over those variables, since the SDK applies env config
	// first and explicit options after. This is the knob to reach for when a
	// destination needs longer than the default.
	ExportTimeout time.Duration

	// Protocol selects the OTLP transport for all signals: otlp.ProtocolGRPC
	// ("grpc") or otlp.ProtocolHTTPProtobuf ("http/protobuf"). Leaving it
	// empty means OTLP/HTTP with protobuf payloads, exactly today's behavior.
	Protocol string
	// TracesProtocol overrides Protocol for the traces signal only, e.g. to
	// send traces over http/protobuf to a destination that rejects gRPC while
	// metrics and logs still use Protocol. Falls back to Protocol when unset.
	TracesProtocol string
	// TracesEndpoint, when set, is the exact URL traces are POSTed to over
	// OTLP/HTTP, used verbatim with no "/v1/traces" suffix; its scheme decides
	// TLS. It takes precedence over OTLPEndpoint for traces only, and metrics
	// and logs keep using OTLPEndpoint. Tracing works with OTLPEndpoint unset.
	// Combining it with a gRPC traces protocol is a configuration error.
	TracesEndpoint string

	// Sampler, when set, replaces the default trace sampler and SamplingRate
	// is ignored. Unset keeps ParentBased(TraceIDRatioBased(SamplingRate)).
	Sampler sdktrace.Sampler

	// Prometheus configuration
	EnablePrometheusMetricsPath bool // EnablePrometheusMetricsPath enables Prometheus /metrics endpoint

	// TLS configuration
	CACertPath string // CACertPath is the file path to a custom CA certificate bundle for the OTLP endpoint

	// Custom attributes
	// CustomAttributes are additional resource attributes to include (as map for JSON serialization)
	CustomAttributes map[string]string

	// ExtraSpanProcessors contains additional OTEL span processors to register alongside the
	// default OTLP exporter (e.g. a Sentry bridge processor for dual export).
	ExtraSpanProcessors []sdktrace.SpanProcessor
}

// effectiveTracesProtocol returns TracesProtocol when set, else falls back to Protocol.
func (c Config) effectiveTracesProtocol() string {
	if c.TracesProtocol != "" {
		return c.TracesProtocol
	}
	return c.Protocol
}

// tracesEndpointForLog describes where traces are sent, for logs and error
// messages. TracesEndpoint is reduced to its scheme and host, since its path,
// query or userinfo can carry a credential; OTLPEndpoint is shown as before.
func (c Config) tracesEndpointForLog() string {
	if c.TracesEndpoint != "" {
		return redactEndpoint(c.TracesEndpoint)
	}
	return c.OTLPEndpoint
}

// redactEndpoint reduces an endpoint URL to its scheme and host. A value that
// does not parse as a URL with a host is replaced with a placeholder rather
// than echoed.
func redactEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<unparseable endpoint>"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// ProviderOption is an option type used to configure the telemetry providers
type ProviderOption func(*Config) error

// WithServiceName sets the service name
func WithServiceName(serviceName string) ProviderOption {
	return func(config *Config) error {
		if serviceName == "" {
			return fmt.Errorf("service name cannot be empty")
		}
		config.ServiceName = serviceName
		return nil
	}
}

// WithServiceVersion sets the service version
func WithServiceVersion(serviceVersion string) ProviderOption {
	return func(config *Config) error {
		if serviceVersion == "" {
			return fmt.Errorf("service version cannot be empty")
		}
		config.ServiceVersion = serviceVersion
		return nil
	}
}

// WithOTLPEndpoint sets the OTLP endpoint
func WithOTLPEndpoint(endpoint string) ProviderOption {
	return func(config *Config) error {
		config.OTLPEndpoint = endpoint
		return nil
	}
}

// WithHeaders sets the headers
func WithHeaders(headers map[string]string) ProviderOption {
	return func(config *Config) error {
		config.Headers = headers
		return nil
	}
}

// WithInsecure sets the insecure flag
func WithInsecure(insecure bool) ProviderOption {
	return func(config *Config) error {
		config.Insecure = insecure
		return nil
	}
}

// WithCACertPath sets the CA certificate path for the OTLP endpoint
func WithCACertPath(path string) ProviderOption {
	return func(config *Config) error {
		config.CACertPath = path
		return nil
	}
}

// WithProtocol sets the OTLP transport protocol for all signals (see otlp.ProtocolGRPC
// and otlp.ProtocolHTTPProtobuf). Leaving it unset preserves the default OTLP/HTTP behavior.
func WithProtocol(protocol string) ProviderOption {
	return func(config *Config) error {
		config.Protocol = protocol
		return nil
	}
}

// WithTracesProtocol overrides the OTLP transport protocol for the traces signal only,
// independent of Protocol. Useful when traces and metrics/logs must reach destinations
// with different transport requirements (e.g. traces over http/protobuf while metrics
// stay on gRPC).
func WithTracesProtocol(protocol string) ProviderOption {
	return func(config *Config) error {
		config.TracesProtocol = protocol
		return nil
	}
}

// WithTracesEndpoint sets an exact URL for trace export, e.g.
// "https://ingest.example.com/v2/telemetry/sink". Traces are POSTed to it
// verbatim over OTLP/HTTP: no "/v1/traces" suffix is appended, and the URL's
// scheme decides TLS regardless of WithInsecure. Headers and the CA cert from
// WithHeaders and WithCACertPath still apply, and are where credentials
// belong: a URL with userinfo or a query string is rejected, as is a path the
// exporter could not send exactly as written (e.g. one with an escaped "/").
// Logs and errors show only the URL's scheme and host.
//
// It takes precedence over WithOTLPEndpoint for traces only; metrics and logs
// keep using the OTLP endpoint. Leaving the OTLP endpoint unset gives a
// traces-only setup. By default (unset), traces go to the OTLP endpoint with
// "/v1/traces" appended. Using it with a gRPC traces protocol makes
// NewCompositeProvider fail, since exact paths only exist in OTLP/HTTP.
func WithTracesEndpoint(endpoint string) ProviderOption {
	return func(config *Config) error {
		config.TracesEndpoint = endpoint
		return nil
	}
}

// WithSampler sets the trace sampler, taking precedence over WithSamplingRate,
// which is then ignored. By default (unset or nil), the sampler is
// ParentBased(TraceIDRatioBased(rate)), which inherits an incoming remote
// parent's decision, including an unsampled one. Supply your own to change
// that, e.g. ParentBased(ratio, WithRemoteParentNotSampled(ratio)) so an
// upstream proxy's unsampled traceparent doesn't suppress this service's spans.
//
// Two caveats when sampling under an unsampled remote parent. The resulting
// traces reference upstream spans that were never exported, so backends show
// them with a missing parent. And sampling every span does not make export
// lossless: spans are still dropped when the queue is full or an export
// fails, so anything that must be counted exactly (billing, for instance)
// needs durable, idempotent records rather than spans alone.
func WithSampler(sampler sdktrace.Sampler) ProviderOption {
	return func(config *Config) error {
		config.Sampler = sampler
		return nil
	}
}

// WithTracingEnabled sets the tracing enabled flag
func WithTracingEnabled(tracingEnabled bool) ProviderOption {
	return func(config *Config) error {
		config.TracingEnabled = tracingEnabled
		return nil
	}
}

// WithMetricsEnabled sets the metrics enabled flag
func WithMetricsEnabled(metricsEnabled bool) ProviderOption {
	return func(config *Config) error {
		config.MetricsEnabled = metricsEnabled
		return nil
	}
}

// WithLoggingEnabled sets the logging enabled flag
func WithLoggingEnabled(loggingEnabled bool) ProviderOption {
	return func(config *Config) error {
		config.LoggingEnabled = loggingEnabled
		return nil
	}
}

// WithSamplingRate sets the sampling rate
func WithSamplingRate(samplingRate float64) ProviderOption {
	return func(config *Config) error {
		config.SamplingRate = samplingRate
		return nil
	}
}

// WithExportTimeout sets the budget for a single export of any OTLP signal,
// applied to both the exporter and the processor or reader driving it. Leaving
// it unset falls back to the signal's OTel environment variables and then to
// otlp.DefaultExportTimeout; a non-positive value is treated the same way.
//
// Reach for this when telemetry goes to a destination that answers slower than
// the default, such as a third-party ingest route. It wins over the
// environment variables.
func WithExportTimeout(exportTimeout time.Duration) ProviderOption {
	return func(config *Config) error {
		config.ExportTimeout = exportTimeout
		return nil
	}
}

// WithEnablePrometheusMetricsPath sets the enable prometheus metrics path flag
func WithEnablePrometheusMetricsPath(enablePrometheusMetricsPath bool) ProviderOption {
	return func(config *Config) error {
		config.EnablePrometheusMetricsPath = enablePrometheusMetricsPath
		return nil
	}
}

// WithCustomAttributes sets the custom resource attributes
func WithCustomAttributes(attributes map[string]string) ProviderOption {
	return func(config *Config) error {
		config.CustomAttributes = attributes
		return nil
	}
}

// WithExtraSpanProcessors appends additional OTEL span processors (e.g. a Sentry bridge).
func WithExtraSpanProcessors(processors ...sdktrace.SpanProcessor) ProviderOption {
	return func(config *Config) error {
		config.ExtraSpanProcessors = append(config.ExtraSpanProcessors, processors...)
		return nil
	}
}

// CompositeProvider combines telemetry providers into a single interface.
// It manages tracer providers, meter providers, Prometheus handlers, and cleanup.
type CompositeProvider struct {
	tracerProvider    trace.TracerProvider          // tracerProvider provides distributed tracing
	meterProvider     metric.MeterProvider          // meterProvider provides metrics collection
	loggerProvider    log.LoggerProvider            // loggerProvider provides log export
	prometheusHandler http.Handler                  // prometheusHandler serves Prometheus metrics
	shutdownFuncs     []func(context.Context) error // shutdownFuncs clean up resources on shutdown
}

// NewCompositeProvider creates the appropriate providers based on provided options
func NewCompositeProvider(
	ctx context.Context,
	options ...ProviderOption,
) (*CompositeProvider, error) {
	config := Config{}
	for _, option := range options {
		if err := option(&config); err != nil {
			return nil, err
		}
	}

	// Create resource for all providers
	// Start with base attributes
	baseAttrs := []attribute.KeyValue{
		semconv.ServiceName(config.ServiceName),
		semconv.ServiceVersion(config.ServiceVersion),
	}

	// Add custom attributes from CLI flags
	if len(config.CustomAttributes) > 0 {
		slog.Debug("adding custom attributes to OTEL resource",
			"count", len(config.CustomAttributes))
		for key, value := range config.CustomAttributes {
			//nolint:gosec // G706: custom attribute key-value from config
			slog.Debug("adding custom attribute to resource",
				"key", key, "value", value)
			baseAttrs = append(baseAttrs, attribute.String(key, value))
		}
	}

	// Apply service defaults first so configured and environment attributes can override them.
	res, err := resource.New(ctx,
		resource.WithService(),
		resource.WithAttributes(baseAttrs...),
		resource.WithFromEnv(), // Reads OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME.
		resource.WithHost(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create resource with service name '%s' and version '%s': %w",
			config.ServiceName, config.ServiceVersion, err)
	}

	// Use strategy selector to determine provider strategies
	selector := &StrategySelector{config: config}

	// Early return for no-op case
	if selector.IsFullyNoOp() {
		slog.Debug("no telemetry configured, using no-op providers")
		return createNoOpProvider(), nil
	}

	// Build composite provider using strategies
	return buildProviders(ctx, config, selector, res)
}

func createNoOpProvider() *CompositeProvider {
	return &CompositeProvider{
		tracerProvider:    tracenoop.NewTracerProvider(),
		meterProvider:     noop.NewMeterProvider(),
		loggerProvider:    lognoop.NewLoggerProvider(),
		prometheusHandler: nil,
		shutdownFuncs:     []func(context.Context) error{},
	}
}

// buildProviders creates a composite provider using the selected strategies
func buildProviders(
	ctx context.Context,
	config Config,
	selector *StrategySelector,
	res *resource.Resource,
) (*CompositeProvider, error) {
	composite := &CompositeProvider{
		shutdownFuncs: []func(context.Context) error{},
	}

	if err := createMetricsProvider(ctx, config, composite, selector, res); err != nil {
		return nil, err
	}

	if err := createTracingProvider(ctx, config, composite, selector, res); err != nil {
		return nil, err
	}

	if err := createLoggingProvider(ctx, config, composite, selector, res); err != nil {
		return nil, err
	}

	slog.Debug("telemetry providers created successfully")
	return composite, nil
}

// createMetricsProvider creates the metrics provider for the composite provider
func createMetricsProvider(
	ctx context.Context,
	config Config,
	composite *CompositeProvider,
	selector *StrategySelector,
	res *resource.Resource,
) error {
	// Create meter provider using selected strategy
	meterStrategy := selector.SelectMeterStrategy()
	meterResult, err := meterStrategy.CreateMeterProvider(ctx, config, res)
	if err != nil {
		return fmt.Errorf(
			"failed to create meter provider with config (endpoint: %s, metrics enabled: %t, prometheus enabled: %t): %w",
			config.OTLPEndpoint,
			config.MetricsEnabled,
			config.EnablePrometheusMetricsPath,
			err)
	}

	composite.meterProvider = meterResult.MeterProvider
	composite.prometheusHandler = meterResult.PrometheusHandler

	if meterResult.ShutdownFunc != nil {
		composite.shutdownFuncs = append(composite.shutdownFuncs, meterResult.ShutdownFunc)
	}

	return nil
}

// createTracingProvider creates the tracing provider for the composite provider
func createTracingProvider(
	ctx context.Context,
	config Config,
	composite *CompositeProvider,
	selector *StrategySelector,
	res *resource.Resource,
) error {
	// Create tracer provider using selected strategy
	tracerStrategy := selector.SelectTracerStrategy()
	tracerProvider, tracerShutdown, err := tracerStrategy.CreateTracerProvider(ctx, config, res)
	if err != nil {
		return fmt.Errorf("failed to create tracer provider with config (endpoint: %s, tracing enabled: %t): %w",
			config.tracesEndpointForLog(),
			config.TracingEnabled,
			err)
	}

	composite.tracerProvider = tracerProvider

	if tracerShutdown != nil {
		composite.shutdownFuncs = append(composite.shutdownFuncs, tracerShutdown)
	}

	return nil
}

// createLoggingProvider creates the logging provider for the composite provider
func createLoggingProvider(
	ctx context.Context,
	config Config,
	composite *CompositeProvider,
	selector *StrategySelector,
	res *resource.Resource,
) error {
	// Create logger provider using selected strategy
	loggerStrategy := selector.SelectLoggerStrategy()
	loggerProvider, loggerShutdown, err := loggerStrategy.CreateLoggerProvider(ctx, config, res)
	if err != nil {
		return fmt.Errorf("failed to create logger provider with config (endpoint: %s, logging enabled: %t): %w",
			config.OTLPEndpoint,
			config.LoggingEnabled,
			err)
	}

	composite.loggerProvider = loggerProvider

	if loggerShutdown != nil {
		composite.shutdownFuncs = append(composite.shutdownFuncs, loggerShutdown)
	}

	return nil
}

// TracerProvider returns the tracer provider
func (p *CompositeProvider) TracerProvider() trace.TracerProvider {
	return p.tracerProvider
}

// MeterProvider returns the primary meter provider
func (p *CompositeProvider) MeterProvider() metric.MeterProvider {
	return p.meterProvider
}

// LoggerProvider returns the logger provider
func (p *CompositeProvider) LoggerProvider() log.LoggerProvider {
	return p.loggerProvider
}

// PrometheusHandler returns the Prometheus metrics handler if configured
func (p *CompositeProvider) PrometheusHandler() http.Handler {
	return p.prometheusHandler
}

// Shutdown gracefully shuts down all providers
func (p *CompositeProvider) Shutdown(ctx context.Context) error {
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var errs []error
	for i, shutdown := range p.shutdownFuncs {
		if err := shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("provider %d shutdown failed: %w", i, err))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("shutdown failed with %d errors: %v", len(errs), errs)
	}
	return nil
}
