// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package azure provides Azure Entra ID authentication for redisconn.
//
// It supplies a [redisconn.DynamicAuth] whose credentials provider returns the
// identity's object ID as the Redis username and a short-lived Entra access
// token as the password. The credential is azidentity.DefaultAzureCredential
// (workload identity, managed identity, or AZURE_CLIENT_ID for a user-assigned
// identity), constructed once and reused. The provider calls GetToken (served
// from azidentity's cache) each time a connection opens and sets
// DefaultConnMaxLifetime to cap connection age. It does not re-authenticate an
// already open connection, so a cached token may be closer to expiry than
// DefaultConnMaxLifetime when its connection opens.
//
// # Azure Cache for Redis
//
// The zero Config uses [Scope]. Config.Username is optional; see below.
//
// # Azure Managed Redis
//
// Microsoft documents both [Scope] and [ManagedRedisScope] as valid for Azure
// Managed Redis, so the zero Config works; Config.Scope may be set to
// [ManagedRedisScope] to use the URL form, but no other scope is accepted.
// Requirements:
//
//   - TLS is required (Microsoft Entra authentication is supported for TLS
//     connections only): set redisconn.Config.TLS.
//   - Azure Managed Redis listens on port 10000 in Microsoft's client samples.
//   - The identity must be added as a Redis user on the cache, optionally with
//     a custom data access policy to restrict its permissions.
//   - The Redis username must be the identity's object ID. Config.Username
//     overrides it; when empty it is derived from the token's "oid" claim.
//
// See https://learn.microsoft.com/en-us/azure/redis/entra-for-authentication.
//
// Setting a static redisconn.Config.Password alongside this DynamicAuth is
// rejected by redisconn.Config.Validate. A token acquisition error fails the
// connection; there is no fallback to unauthenticated access.
package azure
