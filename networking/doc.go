// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package networking provides outbound HTTP client construction with an
// SSRF/egress policy: private-IP and link-local dial blocking, a same-host
// redirect policy, and a body-capped JSON fetch helper. Clients built by
// HttpClientBuilder honour HTTPS_PROXY, HTTP_PROXY and NO_PROXY when private
// IPs are allowed. With the private-IP guard on, they ignore those variables
// unless WithTrustedProxy is set, and a proxied request's target is then
// checked before it is handed to the proxy.
//
// Status: Alpha. The API may change without notice.
package networking
