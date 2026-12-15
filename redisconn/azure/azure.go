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
	"unicode"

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
	// DefaultConnMaxLifetime caps connection age below the roughly one hour
	// token lifetime. The provider runs when a connection opens and does not
	// re-authenticate an open connection, so a token reused from the
	// credential's cache can have less than this lifetime left.
	DefaultConnMaxLifetime = 45 * time.Minute
)

// Config configures Azure Entra ID authentication for Redis.
type Config struct {
	// Username is the Entra principal object ID used as the Redis ACL username.
	// When empty, it is derived from the "oid" claim of the access token.
	Username string
	// Scope is the token scope: empty, Scope or ManagedRedisScope. The default
	// (Scope) already works for Azure Managed Redis; ManagedRedisScope is an
	// optional equivalent. Other values are rejected so a token for another
	// service is never sent to Redis as the password.
	Scope string
}

// maxFieldLen bounds the username, whether explicit or derived from the token.
const maxFieldLen = 256

// Validate checks Username (empty means derive it from the token) and
// restricts Scope to the documented Redis scopes.
func (c Config) Validate() error {
	if err := validateField("username", c.Username); err != nil {
		return err
	}
	switch c.Scope {
	case "", Scope, ManagedRedisScope:
		return nil
	default:
		return errors.New("scope must be empty, azure.Scope or azure.ManagedRedisScope")
	}
}

// validateField rejects over-long values and control characters (Unicode
// category Cc, which includes CR, LF and the C1 controls).
func validateField(name, v string) error {
	if len(v) > maxFieldLen {
		return fmt.Errorf("%s exceeds %d bytes", name, maxFieldLen)
	}
	if strings.ContainsFunc(v, unicode.IsControl) {
		return fmt.Errorf("%s contains control characters", name)
	}
	return nil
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
	if validateField("oid", claims.OID) != nil {
		return "", errors.New("cannot derive username: oid claim is invalid; set Config.Username")
	}
	return claims.OID, nil
}

func wrapError(err error) error {
	return fmt.Errorf("dynamic auth (azureAd): %w", err)
}
