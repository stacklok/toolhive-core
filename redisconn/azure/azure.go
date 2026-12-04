// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/stacklok/toolhive-core/redisconn"
)

// Azure Entra ID scopes and default connection lifetime.
const (
	// Scope is the application-ID form of the Redis token scope. It is the
	// default when Config.Scope is empty. Microsoft documents it, alongside
	// ManagedRedisScope, as valid for both services:
	//   - Azure Cache for Redis:
	//     https://learn.microsoft.com/en-us/azure/azure-cache-for-redis/cache-azure-active-directory-for-authentication
	//   - Azure Managed Redis:
	//     https://learn.microsoft.com/en-us/azure/redis/entra-for-authentication
	Scope = "acca5fbb-b7e4-4009-81f1-37e38fd66d78/.default"
	// ManagedRedisScope is the URL form of the Redis token scope, documented at
	// the links above.
	ManagedRedisScope = "https://redis.azure.com/.default"
	// DefaultConnMaxLifetime is below the roughly one hour token lifetime so
	// pooled connections re-authenticate before their token expires.
	DefaultConnMaxLifetime = 45 * time.Minute
)

// Config configures Azure Entra ID authentication for Redis.
type Config struct {
	// Username is the Entra principal object ID used as the Redis ACL username.
	// When empty, it is derived from the "oid" claim of the access token.
	Username string
	// Scope is the token scope. Empty means Scope (Azure Cache for Redis);
	// use ManagedRedisScope for Azure Managed Redis.
	Scope string
}

// Validate rejects control characters (including CRLF) in Username and Scope.
func (c Config) Validate() error {
	if hasControl(c.Username) {
		return errors.New("username contains control characters")
	}
	if hasControl(c.Scope) {
		return errors.New("scope contains control characters")
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// NewDynamicAuth constructs DefaultAzureCredential without contacting Azure;
// credential resolution remains lazy until a connection requests a token.
func NewDynamicAuth(cfg Config) (*redisconn.DynamicAuth, error) {
	if err := cfg.Validate(); err != nil {
		return nil, wrapError(err)
	}
	credential, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, wrapError(fmt.Errorf("failed to construct Azure credential: %w", err))
	}
	return dynamicAuth(cfg, credential), nil
}

func dynamicAuth(cfg Config, credential azcore.TokenCredential) *redisconn.DynamicAuth {
	scope := cfg.Scope
	if scope == "" {
		scope = Scope
	}
	return &redisconn.DynamicAuth{
		ConnMaxLifetime: DefaultConnMaxLifetime,
		CredentialsProviderContext: func(ctx context.Context) (string, string, error) {
			token, err := credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
			if err != nil {
				return "", "", wrapError(fmt.Errorf("failed to acquire Entra ID token: %w", err))
			}
			username := cfg.Username
			if username == "" {
				if username, err = objectID(token.Token); err != nil {
					return "", "", wrapError(err)
				}
			}
			return username, token.Token, nil
		},
	}
}

// objectID reads the "oid" claim from a JWT without verifying its signature;
// the token came directly from Azure and Redis validates it on connect. The
// token itself is never included in returned errors.
func objectID(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("cannot derive username: access token is not a JWT; set Config.Username")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("cannot derive username: malformed access token payload; set Config.Username")
	}
	var claims struct {
		OID string `json:"oid"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", errors.New("cannot derive username: malformed access token claims; set Config.Username")
	}
	if claims.OID == "" {
		return "", errors.New("cannot derive username: access token has no oid claim; set Config.Username")
	}
	return claims.OID, nil
}

func wrapError(err error) error {
	return fmt.Errorf("dynamic auth (azureAd): %w", err)
}
