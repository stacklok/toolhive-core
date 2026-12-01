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
// The zero Config uses [Scope]. Set Config.Username to the identity's object ID.
//
// # Azure Managed Redis
//
// Azure Managed Redis has no static ACL users, so Entra is the way to get
// per-identity permissions. Set Config.Scope to [ManagedRedisScope] and note:
//
//   - TLS is required: set redisconn.Config.TLS.
//   - The port is 10000 (not 6379/6380).
//   - The identity needs an access policy assignment (a data access policy) on
//     the Redis database, or authentication succeeds but commands are denied.
//   - The Redis username must be the identity's object ID. Config.Username
//     overrides it; when empty it is derived from the token's "oid" claim.
//
// Setting a static redisconn.Config.Password alongside this DynamicAuth is
// rejected by redisconn.Config.Validate. A token acquisition error fails the
// connection; there is no fallback to unauthenticated access.
package azure
