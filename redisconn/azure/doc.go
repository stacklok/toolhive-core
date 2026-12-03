// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package azure provides Azure Entra ID authentication for redisconn.
//
// It supplies a [redisconn.DynamicAuth] whose credentials provider returns the
// identity's object ID as the Redis username and a short-lived Entra access
// token as the password. The credential is azidentity.DefaultAzureCredential
// (workload identity, managed identity, or AZURE_CLIENT_ID for a user-assigned
// identity), constructed once; azidentity caches and refreshes the token.
// DefaultConnMaxLifetime keeps pooled connections shorter-lived than the token.
//
// # Azure Cache for Redis
//
// The zero Config uses [Scope]. Config.Username is optional; see below.
//
// # Azure Managed Redis
//
// Microsoft documents both [Scope] and [ManagedRedisScope] as valid for Azure
// Managed Redis, so the zero Config works; set Config.Scope to
// [ManagedRedisScope] to use the URL form. Requirements:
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
