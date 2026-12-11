// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	admissionExpiryUnix = 1_800_000_000
	admissionMaxAge     = 5 * time.Minute
)

func mintExpiringToken(t *testing.T, key rsaPair, issuer string, exp time.Time, opts ...mintOption) string {
	t.Helper()
	return key.mint(t, issuer, append([]mintOption{
		withClaim(claimIat, exp.Add(-time.Hour).Unix()),
		withClaim(claimExp, exp.Unix()),
	}, opts...)...)
}

func newAdmissionTestValidator(t *testing.T, cfg Config) *Validator {
	t.Helper()
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)
	return v
}

func TestExpiredAdmissionConfig(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	js := newJWKSServer(t, key.jwk)
	admit := func(context.Context, Principal) bool { return true }
	const leewayError = "effective leeway"
	policy := func(maxAge time.Duration) *ExpiredTokenAdmission {
		return &ExpiredTokenAdmission{MaxAge: maxAge, Admit: admit}
	}
	tests := []struct {
		name          string
		admission     *ExpiredTokenAdmission
		leeway        time.Duration
		disableLeeway bool
		providerOnly  bool
		wantErr       string
	}{
		{name: "off"},
		{name: "zero max age", admission: policy(0), wantErr: "must be positive"},
		{name: "negative max age", admission: policy(-time.Second), wantErr: "must be positive"},
		{name: "nil callback", admission: &ExpiredTokenAdmission{MaxAge: admissionMaxAge}, wantErr: "admit must not be nil"},
		{name: "equal to default leeway", admission: policy(time.Minute), wantErr: leewayError},
		{name: "below default leeway", admission: policy(30 * time.Second), wantErr: leewayError},
		{name: "equal to explicit leeway", admission: policy(30 * time.Second), leeway: 30 * time.Second, wantErr: leewayError},
		{name: "above explicit leeway", admission: policy(31 * time.Second), leeway: 30 * time.Second},
		{name: "leeway disabled", admission: policy(30 * time.Second), disableLeeway: true},
		{name: "provider only", admission: policy(admissionMaxAge), providerOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := js.configFor()
			if tt.providerOnly {
				cfg = providerTrust("a", validConfig().Issuer, key).Config
			}
			cfg.ExpiredTokenAdmission = tt.admission
			cfg.Leeway, cfg.DisableLeeway = tt.leeway, tt.disableLeeway

			c1, err := ValidateConfig(cfg)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				v, ctorErr := NewValidator(context.Background(), cfg)
				require.EqualError(t, ctorErr, err.Error())
				assert.Nil(t, v)
				return
			}
			require.NoError(t, err)
			c2, err := ValidateConfig(c1)
			require.NoError(t, err)
			v := newAdmissionTestValidator(t, cfg)
			for _, got := range []Config{c1, c2, v.cfg} {
				assert.Equal(t, c1.Leeway, got.Leeway)
				assert.Equal(t, tt.disableLeeway, got.DisableLeeway)
				assert.Equal(t, tt.providerOnly, got.ProviderOnly)
				if tt.admission == nil {
					assert.Nil(t, got.ExpiredTokenAdmission)
					continue
				}
				require.NotNil(t, got.ExpiredTokenAdmission)
				assert.Equal(t, tt.admission.MaxAge, got.ExpiredTokenAdmission.MaxAge)
				assert.NotNil(t, got.ExpiredTokenAdmission.Admit)
			}
		})
	}
}

func TestExpiredAdmissionConfigMutation(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	for _, normalizeFirst := range []bool{false, true} {
		name := "original config"
		if normalizeFirst {
			name = "normalized config"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := providerTrust("a", validConfig().Issuer, key).Config
			calls := 0
			original := &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(context.Context, Principal) bool {
					calls++
					return true
				},
			}
			cfg.ExpiredTokenAdmission = original
			if normalizeFirst {
				normalized, err := ValidateConfig(cfg)
				require.NoError(t, err)
				original.MaxAge, original.Admit = 0, nil
				cfg = normalized
			}
			v := newAdmissionTestValidator(t, cfg)
			cfg.ExpiredTokenAdmission.MaxAge, cfg.ExpiredTokenAdmission.Admit = 0, nil

			// Exercise public Validate with expiry comfortably outside leeway but inside MaxAge.
			exp := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
			token := mintExpiringToken(t, key, cfg.Issuer, exp)
			p, err := v.Validate(context.Background(), token)
			require.NoError(t, err)
			assert.True(t, p.AdmittedAfterExpiry.Equal(exp))
			assert.Equal(t, 1, calls)
		})
	}
}

func TestExpiredAdmissionBoundaries(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	exp := time.Unix(admissionExpiryUnix, 0).In(time.FixedZone("test", 3600))
	token := mintExpiringToken(t, key, issuer, exp)
	tests := []struct {
		name          string
		age           time.Duration
		disableLeeway bool
		off           bool
		wantCalls     int
		wantRefusal   bool
	}{
		{name: "exactly at expiration", disableLeeway: true, wantCalls: 1},
		{name: "just below max age", age: admissionMaxAge - time.Nanosecond, wantCalls: 1},
		{name: "at max age", age: admissionMaxAge, wantRefusal: true},
		{name: "above max age", age: admissionMaxAge + time.Nanosecond, wantRefusal: true},
		{name: "within default leeway", age: 30 * time.Second},
		{name: "unexpired", age: -time.Second, disableLeeway: true},
		{name: "admission off by default", age: 2 * time.Minute, off: true, wantRefusal: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := providerTrust("a", issuer, key).Config
			cfg.DisableLeeway = tt.disableLeeway
			calls := 0
			if !tt.off {
				cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
					MaxAge: admissionMaxAge,
					Admit: func(context.Context, Principal) bool {
						calls++
						return true
					},
				}
			}
			v := newAdmissionTestValidator(t, cfg)
			p, err := v.validateAt(context.Background(), token, exp.Add(tt.age))
			assert.Equal(t, tt.wantCalls, calls)
			if tt.wantRefusal {
				requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
				return
			}
			require.NoError(t, err)
			if tt.wantCalls == 0 {
				assert.True(t, p.AdmittedAfterExpiry.IsZero())
				return
			}
			assert.True(t, p.AdmittedAfterExpiry.Equal(exp))
			assert.Same(t, time.UTC, p.AdmittedAfterExpiry.Location())
		})
	}
}

func TestExpiredAdmissionCompoundFailures(t *testing.T) {
	t.Parallel()

	key, otherKey := mintRSA(t, "k1"), mintRSA(t, "other")
	exp := time.Unix(admissionExpiryUnix, 0)
	now := exp.Add(2 * time.Minute)
	ctx := context.Background()
	tests := []struct {
		name   string
		option mintOption
		config func(*Config)
		want   Reason
	}{
		{name: "bad signature", option: withMethod(jwt.SigningMethodRS256, otherKey.priv), want: ReasonSignature},
		{name: "unknown kid", option: withKid("unknown"), want: ReasonUnknownKID},
		{name: "disallowed alg", option: withMethod(jwt.SigningMethodHS256, []byte("test signing key")), want: ReasonUnsupportedAlg},
		{name: "critical header", option: withHeader("crit", []string{"extension"}), want: ReasonCriticalHeader},
		{name: "wrong issuer", option: withClaim(claimIss, "https://other.example.com"), want: ReasonExpired},
		{name: "wrong audience", option: withClaim(claimAud, "other-audience"), want: ReasonExpired},
		{name: "future nbf", option: withClaim("nbf", now.Add(2*time.Minute).Unix()), want: ReasonExpired},
		{name: "future iat", option: withClaim(claimIat, now.Add(2*time.Minute).Unix()), want: ReasonExpired},
		{
			name:   "excessive lifetime",
			config: func(cfg *Config) { cfg.MaxTokenLifetime = 30 * time.Minute },
			want:   ReasonExpired,
		},
		{name: "missing subject", option: withoutClaim(claimSub), want: ReasonExpired},
		{name: "empty subject", option: withClaim(claimSub, ""), want: ReasonExpired},
		{name: "denied typ", option: withHeader("typ", "oauth-id-jag+jwt"), want: ReasonExpired},
		{name: "cnf not allowed", option: withClaim("cnf", map[string]string{"jkt": "thumbprint"}), want: ReasonExpired},
		{
			name: "failing check",
			config: func(cfg *Config) {
				cfg.Checks = []Check{CheckFunc(func(map[string]any, time.Time) error { return errors.New("check rejected token") })}
			},
			want: ReasonExpired,
		},
		{name: "missing exp", option: withoutClaim(claimExp), want: ReasonExpirationMissing},
		{name: "null exp", option: withClaim(claimExp, nil), want: ReasonInvalidClaims},
		{name: "zero exp", option: withClaim(claimExp, 0), want: ReasonExpired},
		{name: "opaque token", want: ReasonMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := providerTrust("a", validConfig().Issuer, key).Config
			if tt.config != nil {
				tt.config(&cfg)
			}
			var opts []mintOption
			if tt.option != nil {
				opts = append(opts, tt.option)
			}
			token := "opaque-token"
			if tt.want != ReasonMalformed {
				token = mintExpiringToken(t, key, cfg.Issuer, exp, opts...)
			}

			strict := newAdmissionTestValidator(t, cfg)
			_, strictErr := strict.validateAt(ctx, token, now)
			requireAuthnError(t, strictErr, CodeInvalidToken, tt.want)

			calls := 0
			cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(context.Context, Principal) bool {
					calls++
					return true
				},
			}
			v := newAdmissionTestValidator(t, cfg)
			_, err := v.validateAt(ctx, token, now)
			requireAuthnError(t, err, CodeInvalidToken, tt.want)
			assert.Zero(t, calls)
			assert.Equal(t, tt.want == ReasonMalformed, PossiblyOpaque(strictErr))
			assert.Equal(t, tt.want == ReasonMalformed, PossiblyOpaque(err))
		})
	}
}

func TestExpiredAdmissionCallbackPrincipal(t *testing.T) {
	t.Parallel()

	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "continuation")
	key := mintRSA(t, "k1")
	cfg := providerTrust("a", validConfig().Issuer, key).Config
	exp := time.Unix(admissionExpiryUnix, 0)
	const claim = "authorization_details"
	const raw = `[{"limit":9007199254740993}]`
	calls := 0
	cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
		MaxAge: admissionMaxAge,
		Admit: func(ctx context.Context, p Principal) bool {
			calls++
			assert.Equal(t, "continuation", ctx.Value(contextKey{}))
			got, ok := p.RawClaim(claim)
			assert.True(t, ok)
			assert.Equal(t, raw, string(got))

			p.Claims["added"] = true
			p.Claims[claimSub] = testChanged
			delete(p.Claims, claimAud)
			details := p.Claims["details"].(map[string]any)
			details["kind"] = testChanged
			details["actions"].([]any)[0] = testChanged
			p.Scopes[0] = testChanged
			return true
		},
	}
	v := newAdmissionTestValidator(t, cfg)
	details := map[string]any{"kind": "document", "actions": []any{"fetch", "store"}}
	token := mintExpiringToken(t, key, cfg.Issuer, exp,
		withClaim(claim, json.RawMessage(raw)), withClaim("details", details), withClaim("scope", "documents:read documents:write"))
	p, err := v.validateAt(ctx, token, exp.Add(2*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.NotContains(t, p.Claims, "added")
	assert.Equal(t, testSubject, p.Claims[claimSub])
	assert.Equal(t, testAPIAud, p.Claims[claimAud])
	assert.Equal(t, details, p.Claims["details"])
	assert.Equal(t, []string{"documents:read", "documents:write"}, p.Scopes)
	got, ok := p.RawClaim(claim)
	assert.True(t, ok)
	assert.Equal(t, raw, string(got))
}

func TestExpiredAdmissionCallbackRefusal(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	exp := time.Unix(admissionExpiryUnix, 0)
	now := exp.Add(2 * time.Minute)
	token := mintExpiringToken(t, key, issuer, exp)
	ctx := context.Background()
	strict := newAdmissionTestValidator(t, providerTrust("a", issuer, key).Config)
	_, strictErr := strict.validateAt(ctx, token, now)
	requireAuthnError(t, strictErr, CodeInvalidToken, ReasonExpired)

	const secret = "super-secret-panic-token"
	for _, tt := range []struct {
		name   string
		panics bool
	}{
		{name: "returns false"},
		{name: "panics", panics: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := providerTrust("a", issuer, key).Config
			calls := 0
			cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(context.Context, Principal) bool {
					calls++
					if tt.panics {
						panic(secret)
					}
					return false
				},
			}
			v := newAdmissionTestValidator(t, cfg)
			p, err := v.validateAt(ctx, token, now)
			requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
			assert.Equal(t, 1, calls)
			assert.Equal(t, Principal{}, p)
			assert.ErrorIs(t, err, jwt.ErrTokenExpired)
			if tt.panics {
				assert.ErrorContains(t, err, "callback panicked")
				assert.NotContains(t, err.Error(), secret)
				return
			}
			assert.ErrorIs(t, err, jwt.ErrTokenInvalidClaims)
			assert.EqualError(t, err, strictErr.Error())
		})
	}
}

func TestExpiredAdmissionSingleVerification(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	exp := time.Unix(admissionExpiryUnix, 0)
	token := mintExpiringToken(t, key, issuer, exp)
	for _, tt := range []struct {
		name  string
		admit bool
	}{
		{name: "admitted", admit: true},
		{name: "refused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			cfg.ProviderOnly = true
			provider := &fakeKeyProvider{keys: []PublicKey{{KeyID: "k1", Key: key.priv.Public()}}}
			cfg.KeyProvider = provider
			calls := 0
			cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(context.Context, Principal) bool {
					calls++
					return tt.admit
				},
			}
			v := newAdmissionTestValidator(t, cfg)
			before := provider.calls
			_, err := v.validateAt(context.Background(), token, exp.Add(2*time.Minute))
			assert.Equal(t, 1, calls)
			assert.Equal(t, 1, provider.calls-before, "PublicKeys calls during validation")
			if tt.admit {
				require.NoError(t, err)
			} else {
				requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
			}
		})
	}
}

func TestTrustSetExpiredAdmission(t *testing.T) {
	t.Parallel()

	keyA, keyB := mintRSA(t, "k1"), mintRSA(t, "k1")
	ref := TrustRef{ID: "a", Issuer: "https://a.example.com", Tag: "continuation-a"}
	const issuerB = "https://b.example.com"
	exp := time.Unix(admissionExpiryUnix, 0).In(time.FixedZone("test", 3600))
	tokenA, tokenB := mintExpiringToken(t, keyA, ref.Issuer, exp), mintExpiringToken(t, keyB, issuerB, exp)
	notAfter := exp.Add(3 * time.Minute)
	for _, tt := range []struct {
		name  string
		token string
		now   time.Time
		code  Code
		want  Reason
	}{
		{name: "trust A admits", token: tokenA, now: exp.Add(2 * time.Minute)},
		{name: "trust B is strict", token: tokenB, now: exp.Add(2 * time.Minute), code: CodeInvalidToken, want: ReasonExpired},
		{name: "trust A is stale", token: tokenA, now: notAfter.Add(time.Second), code: CodeUnavailable, want: ReasonTrustStale},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := providerTrust(ref.ID, ref.Issuer, keyA)
			a.Tag, a.NotAfter = ref.Tag, notAfter
			b := providerTrust("b", issuerB, keyB)
			calls := 0
			var observed Principal
			a.Config.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(_ context.Context, p Principal) bool {
					calls++
					observed = p
					return true
				},
			}
			s := newSet(t, []Trust{a, b}, WithClock(func() time.Time { return tt.now }))
			p, err := s.Verify(context.Background(), tt.token)
			if tt.want != "" {
				requireAuthnError(t, err, tt.code, tt.want)
				assert.Zero(t, calls)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, calls)
			assert.Equal(t, ref, observed.Trust)
			assert.Equal(t, exp.UTC(), observed.AdmittedAfterExpiry)
			assert.Equal(t, observed.Trust, p.Trust)
			assert.Equal(t, observed.AdmittedAfterExpiry, p.AdmittedAfterExpiry)
		})
	}
}

func TestPrincipalAdmittedAfterExpiryJSON(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	exp := time.Unix(admissionExpiryUnix, 0).UTC()
	token := mintExpiringToken(t, key, issuer, exp)

	cfg := providerTrust("a", issuer, key).Config
	cfg.DisableLeeway = true
	cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
		MaxAge: admissionMaxAge,
		Admit:  func(context.Context, Principal) bool { return true },
	}
	v := newAdmissionTestValidator(t, cfg)

	ordinary, err := v.validateAt(context.Background(), token, exp.Add(-time.Second))
	require.NoError(t, err)
	ordinaryJSON, err := json.Marshal(ordinary)
	require.NoError(t, err)
	var ordinaryMap map[string]any
	require.NoError(t, json.Unmarshal(ordinaryJSON, &ordinaryMap))
	assert.NotContains(t, ordinaryMap, "AdmittedAfterExpiry")

	admitted, err := v.validateAt(context.Background(), token, exp.Add(time.Minute))
	require.NoError(t, err)
	admittedJSON, err := json.Marshal(admitted)
	require.NoError(t, err)
	var admittedMap map[string]any
	require.NoError(t, json.Unmarshal(admittedJSON, &admittedMap))
	assert.Equal(t, exp.Format(time.RFC3339), admittedMap["AdmittedAfterExpiry"])
}

func TestExpiredAdmissionFractionalExpiry(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	wholeExp := time.Unix(admissionExpiryUnix, 0).UTC()
	token := mintExpiringToken(t, key, issuer, wholeExp,
		withClaim(claimExp, float64(admissionExpiryUnix)+0.75))

	for _, tt := range []struct {
		name        string
		now         time.Time
		wantCalls   int
		wantRefusal bool
	}{
		{name: "at truncated whole-second exp", now: wholeExp, wantCalls: 1},
		{name: "just before max age from truncated exp", now: wholeExp.Add(admissionMaxAge - time.Nanosecond), wantCalls: 1},
		{name: "at max age from truncated exp", now: wholeExp.Add(admissionMaxAge), wantRefusal: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := providerTrust("a", issuer, key).Config
			cfg.DisableLeeway = true
			calls := 0
			cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
				MaxAge: admissionMaxAge,
				Admit: func(context.Context, Principal) bool {
					calls++
					return true
				},
			}
			v := newAdmissionTestValidator(t, cfg)
			p, err := v.validateAt(context.Background(), token, tt.now)
			assert.Equal(t, tt.wantCalls, calls)
			if tt.wantRefusal {
				requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, wholeExp, p.AdmittedAfterExpiry)
		})
	}
}

func TestExpiredAdmissionCheckFailurePreservesExpiredError(t *testing.T) {
	t.Parallel()

	key := mintRSA(t, "k1")
	issuer := validConfig().Issuer
	exp := time.Unix(admissionExpiryUnix, 0).UTC()
	now := exp.Add(2 * time.Minute)

	check, err := RequireClient([]string{"allowed-client"})
	require.NoError(t, err)

	cfg := providerTrust("a", issuer, key).Config
	cfg.Checks = []Check{check}
	calls := 0
	cfg.ExpiredTokenAdmission = &ExpiredTokenAdmission{
		MaxAge: admissionMaxAge,
		Admit: func(context.Context, Principal) bool {
			calls++
			return true
		},
	}
	v := newAdmissionTestValidator(t, cfg)
	token := mintExpiringToken(t, key, issuer, exp, withClaim("client_id", "other-client"))

	_, err = v.validateAt(context.Background(), token, now)
	requireAuthnError(t, err, CodeInvalidToken, ReasonExpired)
	assert.ErrorIs(t, err, jwt.ErrTokenExpired)
	assert.NotErrorIs(t, err, ErrClientNotAllowed)
	assert.Zero(t, calls)
}
