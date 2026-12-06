// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/stacklok/toolhive-core/networking"
)

// ErrTrustUnavailable marks a TrustError for a trust that failed to build for
// a reason that may pass, such as its issuer or key set being unreachable.
// Unlike any other TrustError, such a trust is in the set, as a placeholder:
// Verify answers its tokens with CodeUnavailable and ReasonKeysUnavailable,
// not ReasonUnknownIssuer. The set never retries a placeholder; build a new
// set to try again. Test for it with errors.Is on the TrustError.
var ErrTrustUnavailable = errors.New("authn: trust unavailable")

// errTransientBuild marks a construction error that may pass on a later
// attempt.
var errTransientBuild = errors.New("transient")

// transientError marks err as errTransientBuild without changing its text.
type transientError struct{ err error }

func (e *transientError) Error() string      { return e.err.Error() }
func (e *transientError) Unwrap() error      { return e.err }
func (*transientError) Is(target error) bool { return target == errTransientBuild }

// markTransient marks err as transient. It keeps the text of err, and
// errors.Is still finds the cause. It returns nil for nil.
func markTransient(err error) error {
	if err == nil {
		return nil
	}
	return &transientError{err}
}

// discoveryStatusError is a non-200 answer from the OIDC discovery endpoint.
type discoveryStatusError struct {
	url  string
	code int
}

func (e *discoveryStatusError) Error() string {
	return fmt.Sprintf("authn: OIDC discovery endpoint %s returned status %d", e.url, e.code)
}

// retryableStatus reports whether an HTTP status means "try again later".
func retryableStatus(code int) bool {
	return code >= 500 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
}

// isTransientBuild reports whether a validator construction error may pass on
// a later attempt. A refusal by the egress policy, a bad discovery document
// and an error it does not recognise are permanent, so they fail as loudly as
// before. The exception is a failure of the first JWKS fetch, which init marks
// transient, so it is transient unless it is a refusal by the egress policy.
//
// Go reports a TLS alert sent by the server, such as a demand for a client
// certificate or no common TLS version, as a *net.OpError. Such an error is
// transient here, also during discovery.
func isTransientBuild(err error) bool {
	var status *discoveryStatusError
	var redirect *errRedirectRefused
	switch {
	case err == nil,
		errors.Is(err, errDiscoveryNotTransient),
		errors.Is(err, networking.ErrPrivateIPAddress),
		errors.Is(err, networking.ErrRedirectRefused),
		errors.As(err, &redirect):
		return false
	case errors.As(err, &status):
		return retryableStatus(status.code)
	case errors.Is(err, errTransientBuild),
		errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, context.Canceled):
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	var dnsErr *net.DNSError
	return errors.As(err, &opErr) || errors.As(err, &dnsErr)
}

// unavailableError is Verify's answer for a placeholder trust. It names the
// trust only, never the build error.
func unavailableError(id string) *Error {
	return &Error{Code: CodeUnavailable, Reason: ReasonKeysUnavailable,
		err: fmt.Errorf("trust %q is unavailable: it failed to build", id)}
}
