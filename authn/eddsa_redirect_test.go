// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/networking"
)

const (
	testEdKID = "ed1"
	startPath = "/start"
)

type edPair struct {
	priv ed25519.PrivateKey
	jwk  jwk.Key
}

func mintEd(t *testing.T, kid string) edPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := jwk.Import[jwk.Key](pub)
	require.NoError(t, err)
	require.NoError(t, k.Set(jwk.KeyIDKey, kid))
	return edPair{priv: priv, jwk: k}
}

func (ep edPair) mint(t *testing.T, issuer string, opts ...mintOption) string {
	t.Helper()
	kid, _ := ep.jwk.KeyID()
	spec := mintSpec{
		method:      jwt.SigningMethodEdDSA,
		key:         ep.priv,
		kid:         kid,
		claims:      defaultClaims(issuer),
		extraHeader: map[string]any{},
	}
	for _, o := range opts {
		o(&spec)
	}
	return sign(t, spec)
}

// mintDefault, mintWithEdKid and mintWithRSAKid adapt mint to the token
// function type of the TestEdDSAJWKS table. Extra options are applied after
// the kid override.
func (rp rsaPair) mintDefault(t *testing.T, iss string, opts ...mintOption) string {
	t.Helper()
	return rp.mint(t, iss, opts...)
}

func (rp rsaPair) mintWithEdKid(t *testing.T, iss string, opts ...mintOption) string {
	t.Helper()
	return rp.mint(t, iss, append([]mintOption{withKid(testEdKID)}, opts...)...)
}

func (ep edPair) mintWithRSAKid(t *testing.T, iss string, opts ...mintOption) string {
	t.Helper()
	return ep.mint(t, iss, append([]mintOption{withKid("rs1")}, opts...)...)
}

// withoutEdDSA is the default list narrowed to RS/PS/ES.
func withoutEdDSA() []string {
	return slices.DeleteFunc(DefaultAlgs(), func(a string) bool { return a == algEdDSA })
}

// okpJWK builds an OKP public JWK on crv with an n-byte x value.
func okpJWK(t *testing.T, kid, crv string, n int) jwk.Key {
	t.Helper()
	x := base64.RawURLEncoding.EncodeToString(make([]byte, n))
	k, err := jwk.ParseKey([]byte(fmt.Sprintf(`{"kty":"OKP","crv":%q,"x":%q,"kid":%q}`, crv, x, kid)))
	require.NoError(t, err)
	return k
}

func TestEdDSAJWKS(t *testing.T) {
	t.Parallel()

	ed := mintEd(t, testEdKID)
	rsaKey := mintRSA(t, "rs1")

	tests := []struct {
		name       string
		keys       []jwk.Key
		algs       []string
		token      func(t *testing.T, issuer string, opts ...mintOption) string
		wantReason Reason // empty means accepted
	}{
		{"on by default", []jwk.Key{ed.jwk}, nil, ed.mint, ""},
		{"narrowed to exclude EdDSA", []jwk.Key{ed.jwk}, withoutEdDSA(), ed.mint, ReasonUnsupportedAlg},
		{"EdDSA listed", []jwk.Key{ed.jwk}, []string{algEdDSA}, ed.mint, ""},
		{"EdDSA listed with RS256", []jwk.Key{ed.jwk}, []string{testAlgRS256, algEdDSA}, ed.mint, ""},
		{"RS256 only", []jwk.Key{ed.jwk}, []string{testAlgRS256}, ed.mint, ReasonUnsupportedAlg},
		{"EdDSA listed with RS256, RSA token accepted", []jwk.Key{rsaKey.jwk}, []string{testAlgRS256, algEdDSA},
			rsaKey.mintDefault, ""},
		{"EdDSA only refuses RS256", []jwk.Key{rsaKey.jwk}, []string{algEdDSA},
			rsaKey.mintDefault, ReasonUnsupportedAlg},
		{"X25519 key", []jwk.Key{okpJWK(t, testEdKID, "X25519", 32)}, []string{algEdDSA}, ed.mint, ReasonKeyUnsupported},
		{"RSA key under an EdDSA header", []jwk.Key{rsaKey.jwk}, []string{algEdDSA},
			ed.mintWithRSAKid, ReasonKeyUnsupported},
		{"Ed25519 key under an RS256 header", []jwk.Key{ed.jwk}, []string{testAlgRS256, algEdDSA},
			rsaKey.mintWithEdKid, ReasonKeyUnsupported},
		{"key declares another alg", []jwk.Key{func() jwk.Key {
			k, err := jwk.Import[jwk.Key](ed.priv.Public())
			require.NoError(t, err)
			require.NoError(t, k.Set(jwk.KeyIDKey, testEdKID))
			require.NoError(t, k.Set(jwk.AlgorithmKey, testAlgRS256))
			return k
		}()}, []string{algEdDSA}, ed.mint, ReasonKeyUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			js := newJWKSServer(t, tt.keys...)
			cfg := js.configFor()
			cfg.Algs = tt.algs
			v, err := NewValidator(context.Background(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)

			p, err := v.Validate(context.Background(), tt.token(t, js.srv.URL))
			if tt.wantReason == "" {
				require.NoError(t, err)
				assert.Equal(t, testSubject, p.Subject)
				return
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
		})
	}
}

// TestEdDSARefusesEd448 serves an Ed448 key as raw JSON: jwx does not know
// the curve, so the entry reaches the validator as an unusable placeholder.
func TestEdDSARefusesEd448(t *testing.T) {
	t.Parallel()

	ed := mintEd(t, testEdKID)
	js := newJWKSServer(t)
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed448","x":%q,"kid":%q}]}`, x, testEdKID)
	})
	cfg := js.configFor()
	cfg.Algs = []string{algEdDSA}
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), ed.mint(t, js.srv.URL))
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
}

// TestEdDSARefusesShortEd25519Key serves an Ed25519 JWK whose x is 5 bytes, as
// raw JSON. jwx refuses the key when it parses the set, so the length check in
// ed25519KeyEligible is a backstop; either way the token is refused with
// ReasonKeyUnsupported.
func TestEdDSARefusesShortEd25519Key(t *testing.T) {
	t.Parallel()

	ed := mintEd(t, testEdKID)
	js := newJWKSServer(t)
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 5))
	js.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"kid":%q}]}`, x, testEdKID)
	})
	cfg := js.configFor()
	cfg.Algs = []string{algEdDSA}
	v, err := NewValidator(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(v.Close)

	_, err = v.Validate(context.Background(), ed.mint(t, js.srv.URL))
	requireAuthnError(t, err, CodeInvalidToken, ReasonKeyUnsupported)
}

func TestEdDSAKeyProvider(t *testing.T) {
	t.Parallel()

	ed := mintEd(t, testEdKID)
	rsaKey := mintRSA(t, "rs1")
	short := ed25519.PublicKey(make([]byte, 5))

	tests := []struct {
		name       string
		key        PublicKey
		algs       []string
		wantReason Reason
	}{
		{"on by default", PublicKey{KeyID: testEdKID, Key: ed.priv.Public()}, nil, ""},
		{"narrowed to exclude EdDSA", PublicKey{KeyID: testEdKID, Key: ed.priv.Public()}, withoutEdDSA(), ReasonUnsupportedAlg},
		{"EdDSA listed", PublicKey{KeyID: testEdKID, Key: ed.priv.Public()}, []string{algEdDSA}, ""},
		{"EdDSA listed, declared alg", PublicKey{KeyID: testEdKID, Alg: algEdDSA, Key: ed.priv.Public()}, []string{algEdDSA}, ""},
		{"RSA key under an EdDSA header", PublicKey{KeyID: testEdKID, Key: rsaKey.priv.Public()}, []string{algEdDSA}, ReasonKeyUnsupported},
		{"truncated key", PublicKey{KeyID: testEdKID, Key: short}, []string{algEdDSA}, ReasonKeyUnsupported},
		{"pointer to key", PublicKey{KeyID: testEdKID, Key: &short}, []string{algEdDSA}, ReasonKeyUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := providerConfig(t, &fakeKeyProvider{keys: []PublicKey{tt.key}})
			cfg.Algs = tt.algs
			v, err := NewValidator(context.Background(), cfg)
			require.NoError(t, err)
			t.Cleanup(v.Close)

			_, err = v.Validate(context.Background(), ed.mint(t, cfg.Issuer))
			if tt.wantReason == "" {
				require.NoError(t, err)
				return
			}
			requireAuthnError(t, err, CodeInvalidToken, tt.wantReason)
		})
	}
}

// errUnknownPolicy is the validation error text for an unknown RedirectPolicy.
const errUnknownPolicy = "redirects is not a known policy"

func TestValidateConfigAlgsAndRedirects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"EdDSA in Algs", func(c *Config) { c.Algs = []string{algEdDSA} }, ""},
		{"repeated EdDSA", func(c *Config) { c.Algs = []string{algEdDSA, algEdDSA} }, "repeats"},
		{"Ed448 is not an alg", func(c *Config) { c.Algs = []string{"Ed448"} }, "algs[0]"},
		{"same-host redirects", func(c *Config) { c.Redirects = RedirectsSameHost }, ""},
		{"refuse all redirects", func(c *Config) { c.Redirects = RedirectsNone }, ""},
		{"unknown redirect policy", func(c *Config) { c.Redirects = 7 }, errUnknownPolicy},
		{"negative redirect policy", func(c *Config) { c.Redirects = -1 }, errUnknownPolicy},
		{"provider only accepts either redirect policy", func(c *Config) {
			c.ProviderOnly = true
			c.KeyProvider = &fakeKeyProvider{}
			c.Redirects = RedirectsNone
		}, ""},
		{"provider only refuses an unknown redirect policy", func(c *Config) {
			c.ProviderOnly = true
			c.KeyProvider = &fakeKeyProvider{}
			c.Redirects = 7
		}, errUnknownPolicy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			tt.mutate(&cfg)
			got, err := ValidateConfig(cfg)
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, cfg.Algs, got.Algs)
				assert.Equal(t, cfg.Redirects, got.Redirects)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := ValidateConfig(validConfig())
	require.NoError(t, err)
	assert.Empty(t, cfg.Algs)
	assert.Equal(t, RedirectsSameHost, cfg.Redirects)

	v, err := NewValidator(context.Background(), providerConfig(t, &fakeKeyProvider{}))
	require.NoError(t, err)
	t.Cleanup(v.Close)
	assert.Contains(t, v.algs, algEdDSA)
	assert.Equal(t, allowedAlgs, v.algs)
}

// --- redirects -------------------------------------------------------------

// recorder is a server that records the Authorization header of each request.
type recorder struct {
	srv  *httptest.Server
	hits atomic.Int32
	auth atomic.Value
}

func newRecorder(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *recorder {
	t.Helper()
	rec := &recorder{}
	rec.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.hits.Add(1)
		rec.auth.Store(r.Header.Get("Authorization"))
		h(w, r)
	}))
	t.Cleanup(rec.srv.Close)
	return rec
}

func (r *recorder) authHeader() string {
	s, _ := r.auth.Load().(string)
	return s
}

func okHandler(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }

func redirectTo(target string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }
}

func tokenFile(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(token), 0o600))
	return path
}

func TestRedirectPolicyHTTPClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		policy   RedirectPolicy
		build    func(t *testing.T) (start string, otherHits func() int32)
		wantErr  bool
		wantBody string
	}{
		{
			name:   "none refuses a same-host redirect",
			policy: RedirectsNone,
			build: func(t *testing.T) (string, func() int32) {
				t.Helper()
				var self *recorder
				self = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == startPath {
						redirectTo(self.srv.URL+"/final")(w, r)
						return
					}
					okHandler(w, r)
				})
				return self.srv.URL + startPath, func() int32 { return 0 }
			},
			wantErr: true,
		},
		{
			name:   "same-host follows a same-host redirect",
			policy: RedirectsSameHost,
			build: func(t *testing.T) (string, func() int32) {
				t.Helper()
				var self *recorder
				self = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == startPath {
						redirectTo(self.srv.URL+"/final")(w, r)
						return
					}
					okHandler(w, r)
				})
				return self.srv.URL + startPath, func() int32 { return 0 }
			},
			wantBody: "ok",
		},
		{
			name:   "same-host refuses another host",
			policy: RedirectsSameHost,
			build: func(t *testing.T) (string, func() int32) {
				t.Helper()
				other := newRecorder(t, okHandler)
				self := newRecorder(t, redirectTo(other.srv.URL))
				return self.srv.URL, other.hits.Load
			},
			wantErr: true,
		},
		{
			name:   "same-host stops after the redirect limit",
			policy: RedirectsSameHost,
			build: func(t *testing.T) (string, func() int32) {
				t.Helper()
				var self *recorder
				self = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
					redirectTo(self.srv.URL)(w, r)
				})
				return self.srv.URL, func() int32 {
					// Initial request plus at most MaxRedirects followed hops.
					if self.hits.Load() > int32(networking.MaxRedirects)+1 {
						return self.hits.Load()
					}
					return 0
				}
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start, other := tt.build(t)
			client, err := newHTTPClient(nil, httpClientOptions{allowPrivateIP: true, redirects: tt.policy})
			require.NoError(t, err)

			resp, err := client.Get(start)
			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorContains(t, err, "redirect")
			} else {
				require.NoError(t, err)
				defer resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode)
			}
			assert.Zero(t, other(), "redirect target must not be reached")
		})
	}
}

// TestRedirectSchemeDowngrade checks that https to http on the same host is
// refused under RedirectsSameHost.
func TestRedirectSchemeDowngrade(t *testing.T) {
	t.Parallel()

	// A plain-http server on the same host as the TLS server cannot share a
	// host:port, so the policy is checked directly: it must refuse a downgrade
	// even when host and port match.
	orig, err := http.NewRequest(http.MethodGet, "https://idp.example.com/jwks", nil)
	require.NoError(t, err)
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"https to https", "https://idp.example.com/other", false},
		{"https to http", "http://idp.example.com/jwks", true},
		{"other host", "https://evil.example.com/jwks", true},
		{"other port", "https://idp.example.com:8443/jwks", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			next, err := http.NewRequest(http.MethodGet, tt.target, nil)
			require.NoError(t, err)
			err = networking.SameHostRedirectPolicy()(next, []*http.Request{orig})
			assert.Equal(t, tt.wantErr, err != nil)
		})
	}

	// End to end through authn's client: a TLS server redirects to http on its
	// own host:port. The policy refuses before any dial, so no plain-http
	// listener is needed; an https hop on the same host is followed.
	var tlsSrv *httptest.Server
	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade":
			redirectTo("http://"+tlsSrv.Listener.Addr().String()+"/final")(w, r)
		case "/stay":
			redirectTo(tlsSrv.URL+"/final")(w, r)
		default:
			okHandler(w, r)
		}
	}))
	t.Cleanup(tlsSrv.Close)
	pemPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600))

	client, err := newHTTPClient(nil, httpClientOptions{allowPrivateIP: true, caCertPath: pemPath, redirects: RedirectsSameHost})
	require.NoError(t, err)

	_, err = client.Get(tlsSrv.URL + "/downgrade")
	require.ErrorIs(t, err, networking.ErrRedirectRefused)
	assert.ErrorContains(t, err, "downgrades")

	resp, err := client.Get(tlsSrv.URL + "/stay")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestRedirectsWithSuppliedClient checks that Redirects applies to a supplied
// client with a nil CheckRedirect, and that a client's own CheckRedirect wins.
func TestRedirectsWithSuppliedClient(t *testing.T) {
	t.Parallel()

	errOwn := errors.New("caller policy")
	refusedByAuthn := func(t *testing.T, err error) {
		t.Helper()
		var refused *errRedirectRefused
		require.ErrorAs(t, err, &refused)
	}
	tests := []struct {
		name     string
		check    func(*http.Request, []*http.Request) error
		policy   RedirectPolicy
		wantErr  func(t *testing.T, err error) // nil means the redirect is followed
		wantHits int32
	}{
		{"nil CheckRedirect, none", nil, RedirectsNone, refusedByAuthn, 1},
		{"nil CheckRedirect, same host", nil, RedirectsSameHost, nil, 2},
		{"own CheckRedirect kept over same host", func(*http.Request, []*http.Request) error { return errOwn },
			RedirectsSameHost, func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, errOwn)
			}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var self *recorder
			self = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == startPath {
					redirectTo(self.srv.URL+"/final")(w, r)
					return
				}
				okHandler(w, r)
			})
			client, err := newHTTPClient(&http.Client{CheckRedirect: tt.check}, httpClientOptions{redirects: tt.policy})
			require.NoError(t, err)

			resp, err := client.Get(self.srv.URL + startPath)
			if tt.wantErr != nil {
				tt.wantErr(t, err)
			} else {
				require.NoError(t, err)
				_ = resp.Body.Close()
			}
			assert.Equal(t, tt.wantHits, self.hits.Load())
		})
	}
}

// TestAuthTokenFileAcrossRedirects checks that the token file's bearer token is
// sent on same-host hops and never reaches another host.
func TestAuthTokenFileAcrossRedirects(t *testing.T) {
	t.Parallel()

	const secret = "s3cr3t"

	t.Run("same host: token on every hop", func(t *testing.T) {
		t.Parallel()
		var self *recorder
		var seen atomic.Int32
		self = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer "+secret {
				seen.Add(1)
			}
			if r.URL.Path == startPath {
				redirectTo(self.srv.URL+"/final")(w, r)
				return
			}
			okHandler(w, r)
		})
		client, err := newHTTPClient(nil, httpClientOptions{allowPrivateIP: true, authTokenFile: tokenFile(t, secret), redirects: RedirectsSameHost})
		require.NoError(t, err)
		resp, err := client.Get(self.srv.URL + startPath)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.EqualValues(t, 2, seen.Load())
	})

	for _, tc := range []struct {
		name   string
		policy RedirectPolicy
	}{
		{"refuse all", RedirectsNone},
		{"same host", RedirectsSameHost},
	} {
		t.Run("other host never sees the token, "+tc.name, func(t *testing.T) {
			t.Parallel()
			other := newRecorder(t, okHandler)
			self := newRecorder(t, redirectTo(other.srv.URL))
			client, err := newHTTPClient(nil, httpClientOptions{allowPrivateIP: true, authTokenFile: tokenFile(t, secret), redirects: tc.policy})
			require.NoError(t, err)
			_, err = client.Get(self.srv.URL)
			require.Error(t, err)
			assert.Zero(t, other.hits.Load(), "the redirect target must receive no request")
			assert.Empty(t, other.authHeader())
			assert.NotContains(t, err.Error(), secret)
		})
	}
}

// TestRedirectsThroughValidator covers the option end to end: a JWKS URL that
// redirects within its host works only when opted in.
func TestRedirectsThroughValidator(t *testing.T) {
	t.Parallel()

	ed := mintEd(t, testEdKID)
	for _, tt := range []struct {
		name    string
		policy  RedirectPolicy
		wantErr bool
	}{
		{"no redirects", RedirectsNone, true},
		{"same host", RedirectsSameHost, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			js2 := newJWKSServer(t, ed.jwk)
			base := js2.srv.URL
			js2.setOverride(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved.json" {
					http.Redirect(w, r, base+"/jwks.json", http.StatusFound)
					return
				}
				js2.setOverride(nil)
				js2.srv.Config.Handler.ServeHTTP(w, r)
			})
			cfg := js2.configFor()
			cfg.JWKSURL = base + "/moved.json"
			cfg.Algs = []string{algEdDSA}
			cfg.Redirects = tt.policy
			v, err := NewValidator(context.Background(), cfg)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			t.Cleanup(v.Close)
		})
	}
}

// --- TrustSet --------------------------------------------------------------

func TestTrustSetPerTrustEdDSA(t *testing.T) {
	t.Parallel()

	ed1, ed2 := mintEd(t, "e1"), mintEd(t, "e2")
	js1, js2 := newJWKSServer(t, ed1.jwk), newJWKSServer(t, ed2.jwk)
	trust := func(id string, js *jwksServer, algs []string) Trust {
		cfg := js.configFor()
		cfg.Algs = algs
		return Trust{ID: id, Config: cfg}
	}
	s := newSet(t, []Trust{trust("on", js1, nil), trust("off", js2, withoutEdDSA())})
	ctx := context.Background()

	p, err := s.Verify(ctx, ed1.mint(t, js1.srv.URL))
	require.NoError(t, err)
	assert.Equal(t, "on", p.Trust.ID)

	_, err = s.Verify(ctx, ed2.mint(t, js2.srv.URL))
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)

	// One trust's accepted algs do not extend to another trust's issuer.
	_, err = s.Verify(ctx, ed1.mint(t, js2.srv.URL))
	requireAuthnError(t, err, CodeInvalidToken, ReasonUnsupportedAlg)
}

func TestTrustSetValidatesNewFields(t *testing.T) {
	t.Parallel()

	iss := newTSIssuer(t)
	bad := iss.trust("bad")
	bad.Config.Algs = []string{"Ed448"}
	badRedirects := newTSIssuer(t).trust("bad-redirects")
	badRedirects.Config.Redirects = 9

	s, errs := NewTrustSet(context.Background(), []Trust{bad, badRedirects})
	require.Len(t, errs, 2)
	s.Close()
}

func TestDefaultAlgs(t *testing.T) {
	t.Parallel()

	want := []string{
		"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
	}
	assert.Equal(t, want, DefaultAlgs())

	t.Run("equals what an empty Algs accepts", func(t *testing.T) {
		t.Parallel()
		v, err := NewValidator(context.Background(), providerConfig(t, &fakeKeyProvider{}))
		require.NoError(t, err)
		t.Cleanup(v.Close)
		assert.Equal(t, DefaultAlgs(), v.algs)
	})

	t.Run("callers cannot change later results", func(t *testing.T) {
		t.Parallel()
		cfg := providerConfig(t, &fakeKeyProvider{})
		cfg.Algs = DefaultAlgs()
		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)

		got := DefaultAlgs()
		got[0] = "mutated"
		_ = append(got[:1], algEdDSA)
		assert.Equal(t, want, DefaultAlgs())
		assert.Equal(t, want, v.algs)

		w, err := NewValidator(context.Background(), providerConfig(t, &fakeKeyProvider{}))
		require.NoError(t, err)
		t.Cleanup(w.Close)
		assert.Equal(t, want, w.algs)
	})

	t.Run("defaults accept Ed25519 and RSA tokens", func(t *testing.T) {
		t.Parallel()
		ed := mintEd(t, testEdKID)
		rsaKey := mintRSA(t, "rs1")
		js := newJWKSServer(t, ed.jwk, rsaKey.jwk)
		cfg := js.configFor()

		v, err := NewValidator(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(v.Close)
		_, err = v.Validate(context.Background(), ed.mint(t, js.srv.URL))
		require.NoError(t, err)
		_, err = v.Validate(context.Background(), rsaKey.mint(t, js.srv.URL))
		require.NoError(t, err)
	})
}
