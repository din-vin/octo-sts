// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package register

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v4"
	"github.com/octo-sts/app/pkg/provider"
	"github.com/stretchr/testify/require"
)

const (
	issuer    = "https://oidc.vercel.com/team"
	audience  = "https://sts.example.com"
	registrar = "owner:team:project:my-app:environment:production"
	secretPEM = "-----BEGIN RSA PRIVATE KEY-----\nfake-key\n-----END RSA PRIVATE KEY-----\n"
)

type call struct{ method, path, body, auth string }

type fixture struct {
	t     *testing.T
	key   *rsa.PrivateKey
	h     *Handler
	calls []call
	// fail makes the first request whose path starts with it return 500.
	fail string
	// failBody does the same for the first request whose body contains it.
	failBody string
	owner    string
	// list and listBody are the answer to listing KMS issuers.
	list     int
	listBody string
}

func newFixture(t *testing.T) *fixture {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	provider.AddTestKeySetVerifier(t, issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}})
	f := &fixture{t: t, key: key, owner: "Din-Vin", list: http.StatusOK}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, call{r.Method, r.URL.Path, string(body), r.Header.Get("Authorization")})
		if (f.fail != "" && strings.HasPrefix(r.URL.Path, f.fail)) || (f.failBody != "" && strings.Contains(string(body), f.failBody)) {
			w.WriteHeader(http.StatusInternalServerError)
			// Echo the request, to prove that a response body is never logged.
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "boom", "message": string(body)}})
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/app-manifests/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "slug": "my-app", "pem": secretPEM, "owner": map[string]string{"login": f.owner}})
		case r.URL.Path == "/login/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"short-lived"}`))
		case strings.HasPrefix(r.URL.Path, "/v1/connect/token/"):
			_, _ = w.Write([]byte(`{"token":"from-connector"}`))
		case r.URL.Path == "/v1/kms/issuers" && r.Method == http.MethodGet:
			w.WriteHeader(f.list)
			_, _ = w.Write([]byte(f.listBody))
		case r.URL.Path == "/v1/kms/issuers":
			_, _ = w.Write([]byte(`{"id":"iss_new"}`))
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"envs":[{"id":"e1","key":"PORT"},{"id":"e2","key":"APP_SECRET_CERTIFICATE_ENV_VAR"}]}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	f.h = &Handler{
		Config: &Config{
			Registrars: []string{registrar}, Issuer: issuer, AppOwners: []string{"din-vin"},
			TeamID: "team_1", ProjectID: "prj_1", DeploymentID: "dpl_1", VercelToken: "static",
		},
		Audience: audience, AppIDs: []int64{1}, Client: srv.Client(), GitHubAPI: srv.URL, VercelAPI: srv.URL,
		Identity: func() (string, error) { return "own-identity", nil },
	}
	return f
}

func (f *fixture) token(claims jwt.MapClaims) string {
	all := jwt.MapClaims{"iss": issuer, "aud": audience, "sub": registrar, "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		all[k] = v
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, all).SignedString(f.key)
	require.NoError(f.t, err)
	return s
}

func (f *fixture) post(token string) (int, map[string]any, string) {
	return f.postTo("/apps", token)
}

func (f *fixture) postTo(path, token string) (int, map[string]any, string) {
	var logs bytes.Buffer
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"code":"the-code"}`))
	r = r.WithContext(clog.WithLogger(r.Context(), clog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	raw := w.Body.String()
	require.NotContains(f.t, raw+logs.String(), "fake-key")
	require.NotContains(f.t, raw+logs.String(), "the-code")
	var out map[string]any
	require.NoError(f.t, json.Unmarshal([]byte(raw), &out))
	return w.Code, out, logs.String()
}

// saved returns the variables sent to Vercel.
func (f *fixture) saved() map[string]string {
	out := map[string]string{}
	for _, c := range f.calls {
		if c.method == http.MethodPost && c.path == "/v10/projects/prj_1/env" {
			var v struct{ Key, Value string }
			require.NoError(f.t, json.Unmarshal([]byte(c.body), &v))
			out[v.Key] = v.Value
		}
	}
	return out
}

func TestRegisterReplacesKeyVariableThenAppends(t *testing.T) {
	f := newFixture(t)
	status, out, _ := f.post(f.token(nil))
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, map[string]any{"id": float64(42), "slug": "my-app"}, out)
	require.Equal(t, map[string]string{"GITHUB_APP_IDS": "42", "KMS_PROVIDER": "vercel", "KMS_KEYS": "iss_new"}, f.saved())

	require.Equal(t, "/app-manifests/the-code/conversions", f.calls[2].path)
	require.Empty(t, f.calls[2].auth)
	var sent struct{ ImportKey, Algorithm string }
	require.NoError(t, json.Unmarshal([]byte(f.calls[3].body), &sent))
	require.Equal(t, secretPEM, sent.ImportKey)
	require.Equal(t, "RS256", sent.Algorithm)
	for i, c := range f.calls {
		if i != 3 {
			require.NotContains(t, c.body, "fake-key", c.path)
		}
		if i != 2 {
			require.Equal(t, "Bearer static", c.auth)
		}
	}
	require.Equal(t, call{http.MethodDelete, "/v10/projects/prj_1/env/e2", "", "Bearer static"}, f.calls[len(f.calls)-2])
	last := f.calls[len(f.calls)-1]
	require.Equal(t, "/v13/deployments", last.path)
	require.Contains(t, last.body, `"deploymentId":"dpl_1"`)

	f = newFixture(t)
	f.h.AppIDs, f.h.KMSKeys = []int64{7}, []string{"iss_7"}
	status, _, _ = f.post(f.token(nil))
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, map[string]string{"GITHUB_APP_IDS": "7,42", "KMS_PROVIDER": "vercel", "KMS_KEYS": "iss_7,iss_new"}, f.saved())
	status, _, _ = f.post(f.token(nil))
	require.Equal(t, http.StatusConflict, status)
}

func TestRegisterWithPolicySavesKeyVariable(t *testing.T) {
	f := newFixture(t)
	f.h.Config.VercelToken, f.h.Config.PolicyID = "", "pol_1"
	status, _, _ := f.post(f.token(nil))
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, map[string]string{"GITHUB_APP_IDS": "42", keyVariable: secretPEM}, f.saved())

	// Vercel is asked for access before the one-time code is spent.
	paths := make([]string, 0, len(f.calls))
	for _, c := range f.calls {
		paths = append(paths, c.method+" "+c.path)
	}
	require.Equal(t, []string{
		"POST /login/oauth/token", "POST /app-manifests/the-code/conversions",
		"POST /v10/projects/prj_1/env", "POST /v10/projects/prj_1/env", "POST /v13/deployments",
	}, paths)
	require.Equal(t, "Bearer short-lived", f.calls[4].auth)

	f = newFixture(t)
	f.h.Config.VercelToken, f.h.Config.PolicyID = "", "pol_1"
	f.h.KMSKeys = []string{"iss_1"}
	status, _, _ = f.post(f.token(nil))
	require.Equal(t, http.StatusConflict, status)
	require.Len(t, f.calls, 1)
}

func TestTokenWinsOverOtherSignIns(t *testing.T) {
	f := newFixture(t)
	f.h.Config.Connector, f.h.Config.PolicyID = "vercel/vercel", "pol_1"
	status, _, _ := f.postTo("/apps/check", f.token(nil))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "/v1/kms/issuers", f.calls[0].path)
	require.Equal(t, "Bearer static", f.calls[0].auth)
}

func TestRegisterRefusesOtherCallers(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := newFixture(t)
	forged := (&fixture{t: t, key: other}).token(nil)
	for name, token := range map[string]string{
		"no token":            "",
		"wrong signature":     forged,
		"another project":     f.token(jwt.MapClaims{"sub": "owner:team:project:other:environment:production"}),
		"preview environment": f.token(jwt.MapClaims{"sub": "owner:team:project:my-app:environment:preview"}),
		"another audience":    f.token(jwt.MapClaims{"aud": "https://vercel.com/team"}),
		"another issuer":      f.token(jwt.MapClaims{"iss": "https://oidc.vercel.com/other"}),
		"expired":             f.token(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}),
	} {
		t.Run(name, func(t *testing.T) {
			status, _, _ := f.post(token)
			require.Equal(t, http.StatusUnauthorized, status)
		})
	}
	require.Empty(t, f.calls)
}

func TestRegisterFailures(t *testing.T) {
	t.Run("no Vercel access keeps the code unspent", func(t *testing.T) {
		f := newFixture(t)
		f.h.Config.VercelToken, f.h.Config.PolicyID = "", "pol_1"
		f.fail = "/login/"
		status, _, _ := f.post(f.token(nil))
		require.Equal(t, http.StatusBadGateway, status)
		require.Len(t, f.calls, 1)
	})
	t.Run("a token without KMS access keeps the code unspent", func(t *testing.T) {
		f := newFixture(t)
		f.list = http.StatusForbidden
		status, out, _ := f.post(f.token(nil))
		require.Equal(t, http.StatusBadGateway, status)
		require.Contains(t, out["error"], "may not use Vercel KMS")
		require.Len(t, f.calls, 1)
	})
	t.Run("foreign app owner", func(t *testing.T) {
		f := newFixture(t)
		f.owner = "someone"
		status, out, _ := f.post(f.token(nil))
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, "my-app", out["slug"])
		require.Len(t, f.calls, 3)
	})
	t.Run("failed import changes nothing", func(t *testing.T) {
		f := newFixture(t)
		f.failBody = "fake-key"
		status, out, logs := f.post(f.token(nil))
		require.Equal(t, http.StatusBadGateway, status)
		require.Equal(t, "my-app", out["slug"])
		require.Contains(t, logs, "500 boom")
		require.NotContains(t, f.saved(), "KMS_KEYS")
		require.NotContains(t, f.saved(), "GITHUB_APP_IDS")
	})
}

func TestCheckWithConnector(t *testing.T) {
	f := newFixture(t)
	f.h.Config.VercelToken, f.h.Config.Connector, f.h.Config.ConnectorScope = "", "vercel/vercel", "writer"
	status, out, _ := f.postTo("/apps/check", f.token(nil))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, map[string]any{"ready": true}, out)
	require.Len(t, f.calls, 3)
	require.Equal(t, call{http.MethodPost, "/v1/connect/token/vercel/vercel", `{"scopes":["writer"],"subject":{"type":"app"}}`, "Bearer own-identity"}, f.calls[0])
	require.Equal(t, "Bearer from-connector", f.calls[1].auth)
	require.Equal(t, map[string]string{"KMS_PROVIDER": "vercel"}, f.saved())

	status, _, _ = f.postTo("/apps/check", "")
	require.Equal(t, http.StatusUnauthorized, status)

	f.list = http.StatusForbidden
	status, _, logs := f.postTo("/apps/check", f.token(nil))
	require.Equal(t, http.StatusBadGateway, status)
	require.Contains(t, logs, "answered 403")

	f.listBody = `{"error":{"code":"forbidden","invalidToken":true}}`
	_, out, _ = f.postTo("/apps/check", f.token(nil))
	require.Contains(t, out["error"], "not valid")
}

func TestLoad(t *testing.T) {
	for _, k := range []string{"OCTOSTS_REGISTRARS", "OCTOSTS_REGISTRAR_ISSUER", "OCTOSTS_APP_OWNERS", "OCTOSTS_VERCEL_TEAM_ID", "OCTOSTS_VERCEL_PROJECT_ID", "OCTOSTS_VERCEL_TOKEN", "OCTOSTS_VERCEL_OIDC_POLICY", "OCTOSTS_VERCEL_CONNECTOR"} {
		t.Setenv(k, "")
	}
	c, err := Load()
	require.NoError(t, err)
	require.Nil(t, c)

	t.Setenv("OCTOSTS_REGISTRARS", registrar)
	_, err = Load()
	require.Error(t, err)
	t.Setenv("OCTOSTS_REGISTRAR_ISSUER", issuer)
	t.Setenv("OCTOSTS_APP_OWNERS", "din-vin")
	t.Setenv("OCTOSTS_VERCEL_TEAM_ID", "team_1")
	t.Setenv("OCTOSTS_VERCEL_PROJECT_ID", "prj_1")
	_, err = Load()
	require.Error(t, err)
	t.Setenv("OCTOSTS_VERCEL_OIDC_POLICY", "pol_1")
	c, err = Load()
	require.NoError(t, err)
	require.Equal(t, []string{registrar}, c.Registrars)
}
