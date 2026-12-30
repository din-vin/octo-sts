// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package vercel

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/require"
)

func TestNewProviderRequiresIssuer(t *testing.T) {
	p, err := NewProvider(t.Context(), "")
	require.Error(t, err)
	require.Nil(t, p)
}

func TestSignBuildsGitHubAppJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/kms/issuers/iss_test/sign/message", r.URL.Path)
		require.Equal(t, "Bearer test-oidc", r.Header.Get("Authorization"))

		var body struct {
			Message string `json:"message"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		msg, err := base64.StdEncoding.DecodeString(body.Message)
		require.NoError(t, err)

		sum := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		require.NoError(t, err)
		require.NoError(t, json.NewEncoder(w).Encode(map[string]string{
			"signature": base64.StdEncoding.EncodeToString(sig),
		}))
	}))
	t.Cleanup(srv.Close)

	t.Setenv("VERCEL_KMS_API_BASE", srv.URL)
	t.Setenv("VERCEL_OIDC_TOKEN", "test-oidc")

	p, err := NewProvider(t.Context(), "iss_test")
	require.NoError(t, err)

	token, err := p.Sign(jwt.MapClaims{"iss": "123", "iat": 1, "exp": 4102444800})
	require.NoError(t, err)

	parsed, err := jwt.Parse(token, func(tok *jwt.Token) (any, error) {
		return &key.PublicKey, nil
	})
	require.NoError(t, err)
	require.True(t, parsed.Valid)
}

func TestOIDCTokenPrefersLatestRequest(t *testing.T) {
	requestToken.Store(nil)
	t.Cleanup(func() { requestToken.Store(nil) })

	t.Setenv("VERCEL_OIDC_TOKEN_FILE", "")
	t.Setenv("VERCEL_OIDC_TOKEN", "")
	_, err := oidcToken()
	require.Error(t, err)

	t.Setenv("VERCEL_OIDC_TOKEN", "from-env")
	observe := func(token string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if token != "" {
			r.Header.Set("x-vercel-oidc-token", token)
		}
		ObserveRequest(r)
		got, err := oidcToken()
		require.NoError(t, err)
		return got
	}
	require.Equal(t, "from-env", observe(""))
	require.Equal(t, "first", observe("first"))
	require.Equal(t, "rotated", observe("rotated"))
	require.Equal(t, "rotated", observe(""))
}
