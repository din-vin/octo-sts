// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package register lets approved Vercel projects add a GitHub App to this
// deployment. The caller sends the one-time code from GitHub's app manifest
// flow, not the private key: the key goes from GitHub to Vercel through this
// process only.
//
// With an access token, stored here or in a Vercel Connect connector, keys go
// to Vercel KMS. A Vercel OIDC policy can't
// grant KMS, so with a policy the key is saved as a sensitive variable, which
// holds one app.
package register

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/chainguard-dev/clog"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/kelseyhightower/envconfig"
	"github.com/octo-sts/app/pkg/provider"
)

// Config is empty, and registration is off, unless Registrars is set.
type Config struct {
	// Registrars are the exact Vercel OIDC subjects that may add apps, such as
	// owner:my-team:project:my-app:environment:production.
	Registrars []string `envconfig:"OCTOSTS_REGISTRARS"`
	// Issuer is the Vercel team issuer, https://oidc.vercel.com/<team>.
	Issuer string `envconfig:"OCTOSTS_REGISTRAR_ISSUER"`
	// AppOwners are the GitHub accounts whose apps are accepted.
	AppOwners []string `envconfig:"OCTOSTS_APP_OWNERS"`

	TeamID       string `envconfig:"OCTOSTS_VERCEL_TEAM_ID"`
	ProjectID    string `envconfig:"OCTOSTS_VERCEL_PROJECT_ID"`
	DeploymentID string `envconfig:"VERCEL_DEPLOYMENT_ID"`
	// One of these signs in to Vercel: Connector if set, then VercelToken, then
	// PolicyID. Connector names a Vercel Connect connector that holds an access
	// token, as <uid> or <uid>#<scope label>. The token may import KMS keys and
	// change this project. PolicyID is an OIDC policy for the deployment's own
	// identity.
	VercelToken string `envconfig:"OCTOSTS_VERCEL_TOKEN"`
	PolicyID    string `envconfig:"OCTOSTS_VERCEL_OIDC_POLICY"`

	Connector string `envconfig:"OCTOSTS_VERCEL_CONNECTOR"`
}

// Load reads the configuration. It returns nil when registration is off.
func Load() (*Config, error) {
	var c Config
	if err := envconfig.Process("", &c); err != nil {
		return nil, err
	}
	c.VercelToken = strings.TrimSpace(c.VercelToken)
	if len(c.Registrars) == 0 {
		return nil, nil
	}
	if c.Issuer == "" || len(c.AppOwners) == 0 || c.TeamID == "" || c.ProjectID == "" {
		return nil, errors.New("OCTOSTS_REGISTRARS needs OCTOSTS_REGISTRAR_ISSUER, OCTOSTS_APP_OWNERS, OCTOSTS_VERCEL_TEAM_ID and OCTOSTS_VERCEL_PROJECT_ID")
	}
	if c.VercelToken == "" && c.Connector == "" && c.PolicyID == "" {
		return nil, errors.New("OCTOSTS_REGISTRARS needs OCTOSTS_VERCEL_TOKEN, OCTOSTS_VERCEL_CONNECTOR or OCTOSTS_VERCEL_OIDC_POLICY")
	}
	return &c, nil
}

// Handler serves POST /apps, and POST /apps/check, which tells a caller whether
// registration would work before it creates an app.
type Handler struct {
	Config *Config
	// Audience is what a caller's token must be issued for: this deployment.
	Audience string
	// AppIDs and KMSKeys are the apps this deployment already signs for with
	// Vercel KMS. New apps are added to them.
	AppIDs  []int64
	KMSKeys []string
	// Identity returns this deployment's own Vercel OIDC token.
	Identity func() (string, error)

	Client    *http.Client
	GitHubAPI string
	VercelAPI string

	// mu keeps two registrations in this instance from overwriting each
	// other's app list. Instances don't share it: register one app at a time.
	mu sync.Mutex
}

type app struct {
	ID    int64  `json:"id"`
	Slug  string `json:"slug"`
	PEM   string `json:"pem"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// failure is an error whose message is safe to show the caller.
type failure struct {
	status  int
	message string
	cause   error
}

func (f *failure) Error() string { return f.message }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	subject, err := h.authenticate(r)
	if err != nil {
		clog.WarnContextf(ctx, "app registration refused: %v", err)
		reply(w, http.StatusUnauthorized, map[string]any{"error": "this caller may not register apps"})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/check") {
		if _, err := h.prepare(context.WithoutCancel(ctx)); err != nil {
			h.fail(ctx, w, subject, err, map[string]any{})
			return
		}
		reply(w, http.StatusOK, map[string]any{"ready": true})
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || body.Code == "" {
		reply(w, http.StatusBadRequest, map[string]any{"error": "a manifest code is required"})
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	// A caller that disconnects must not leave an app half registered.
	a, err := h.register(context.WithoutCancel(ctx), body.Code)
	out := map[string]any{}
	if a != nil {
		out["id"], out["slug"] = a.ID, a.Slug
	}
	if err != nil {
		h.fail(ctx, w, subject, err, out)
		return
	}
	clog.InfoContextf(ctx, "app %d registered by %s", a.ID, subject)
	reply(w, http.StatusCreated, out)
}

func (h *Handler) fail(ctx context.Context, w http.ResponseWriter, subject string, err error, out map[string]any) {
	f := &failure{status: http.StatusBadGateway, message: "registration failed", cause: err}
	errors.As(err, &f)
	clog.ErrorContextf(ctx, "app registration for %s failed: %s: %v", subject, f.message, f.cause)
	out["error"] = f.message
	reply(w, f.status, out)
}

func (h *Handler) authenticate(r *http.Request) (string, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", errors.New("no bearer token")
	}
	p, err := provider.Get(r.Context(), h.Config.Issuer)
	if err != nil {
		return "", err
	}
	tok, err := p.Verifier(&oidc.Config{ClientID: h.Audience}).Verify(r.Context(), raw)
	if err != nil {
		return "", err
	}
	if !slices.Contains(h.Config.Registrars, tok.Subject) {
		return "", fmt.Errorf("subject %q is not a registrar", tok.Subject)
	}
	return tok.Subject, nil
}

// prepare signs in to Vercel and proves that it may reach KMS and change this
// project. GitHub's code works once and the key can't be fetched again, so as
// much as possible has to fail here. Whether it may also import a key only
// shows on a real import.
func (h *Handler) prepare(ctx context.Context) (string, error) {
	if h.Config.DeploymentID == "" {
		return "", &failure{http.StatusInternalServerError, "octo-sts can't redeploy itself: VERCEL_DEPLOYMENT_ID is not set", nil}
	}
	token, err := h.vercelToken(ctx)
	if err != nil {
		return "", &failure{http.StatusBadGateway, "octo-sts could not sign in to Vercel", err}
	}
	if !h.useKMS() {
		if len(h.KMSKeys) > 0 {
			return "", &failure{http.StatusConflict, "octo-sts already uses Vercel KMS, which an OIDC policy can't add keys to", nil}
		}
		return token, nil
	}

	if err := h.vercel(ctx, token, http.MethodGet, "/v1/kms/issuers", nil, nil); err != nil {
		message := "octo-sts may not use Vercel KMS"
		var refused *statusError
		if errors.As(err, &refused) && refused.invalidToken {
			message = "Vercel says the access token that octo-sts uses is not valid"
		}
		return "", &failure{http.StatusBadGateway, message, err}
	}
	// Registering sets this to the same value.
	if err := h.saveVariable(ctx, token, variable{"KMS_PROVIDER", "vercel", "encrypted"}); err != nil {
		return "", &failure{http.StatusBadGateway, "octo-sts may not change its own Vercel settings", err}
	}
	return token, nil
}

func (h *Handler) useKMS() bool { return h.Config.VercelToken != "" || h.Config.Connector != "" }

func (h *Handler) register(ctx context.Context, code string) (*app, error) {
	token, err := h.prepare(ctx)
	if err != nil {
		return nil, err
	}

	var a app
	header := http.Header{"Accept": {"application/vnd.github+json"}, "User-Agent": {"octo-sts"}}
	if err := h.do(ctx, http.MethodPost, h.GitHubAPI+"/app-manifests/"+url.PathEscape(code)+"/conversions", header, nil, &a); err != nil {
		return nil, &failure{http.StatusBadGateway, "GitHub did not accept the manifest code", err}
	}
	if a.ID == 0 || a.PEM == "" {
		return nil, &failure{http.StatusBadGateway, "GitHub returned no app", nil}
	}
	if !slices.ContainsFunc(h.Config.AppOwners, func(o string) bool { return strings.EqualFold(o, a.Owner.Login) }) {
		return &a, &failure{http.StatusForbidden, "apps owned by " + a.Owner.Login + " are not accepted", nil}
	}
	if slices.Contains(h.AppIDs, a.ID) && len(h.KMSKeys) > 0 {
		return &a, &failure{http.StatusConflict, "this app is already registered", nil}
	}

	if !h.useKMS() {
		if err := h.configure(ctx, token, []variable{
			{"GITHUB_APP_IDS", strconv.FormatInt(a.ID, 10), "sensitive"},
			{keyVariable, a.PEM, "sensitive"},
		}); err != nil {
			return &a, &failure{http.StatusBadGateway, "octo-sts could not be configured to use the app", err}
		}
		h.AppIDs = []int64{a.ID}
		return &a, nil
	}

	var issuer struct {
		ID string `json:"id"`
	}
	err = h.vercel(ctx, token, http.MethodPost, "/v1/kms/issuers", map[string]any{
		"name":      fmt.Sprintf("octo-sts-%d", a.ID),
		"algorithm": "RS256",
		"importKey": a.PEM,
		"policy": map[string]any{
			"kind":         "project-grant",
			"teamId":       h.Config.TeamID,
			"projectId":    h.Config.ProjectID,
			"environments": []string{"production"},
		},
	}, &issuer)
	if err == nil && issuer.ID == "" {
		err = errors.New("no issuer ID in the response")
	}
	if err != nil {
		return &a, &failure{http.StatusBadGateway, "Vercel KMS did not store the key", err}
	}

	// Without KMS keys, the current app IDs belong to a key variable, which
	// can't be combined with KMS and is removed below.
	var ids, keys []string
	if len(h.KMSKeys) > 0 {
		for _, id := range h.AppIDs {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
		keys = slices.Clone(h.KMSKeys)
	}
	ids = append(ids, strconv.FormatInt(a.ID, 10))
	keys = append(keys, issuer.ID)
	if err := h.configure(ctx, token, []variable{
		{"GITHUB_APP_IDS", strings.Join(ids, ","), "sensitive"},
		{"KMS_PROVIDER", "vercel", "encrypted"},
		{"KMS_KEYS", strings.Join(keys, ","), "encrypted"},
	}); err != nil {
		return &a, &failure{http.StatusBadGateway, "the key is stored, but octo-sts could not be configured to use it", err}
	}
	h.AppIDs, h.KMSKeys = nil, keys
	for _, id := range ids {
		n, _ := strconv.ParseInt(id, 10, 64)
		h.AppIDs = append(h.AppIDs, n)
	}
	return &a, nil
}

// keyVariable holds the private key itself, not the name of a variable.
const keyVariable = "APP_SECRET_CERTIFICATE_ENV_VAR"

type variable struct{ key, value, kind string }

// configure saves the variables and starts a deployment that reads them.
func (h *Handler) configure(ctx context.Context, token string, vars []variable) error {
	keepKey := false
	for _, v := range vars {
		keepKey = keepKey || v.key == keyVariable
		if err := h.saveVariable(ctx, token, v); err != nil {
			return fmt.Errorf("saving %s: %w", v.key, err)
		}
	}
	if !keepKey {
		if err := h.removeKeyVariable(ctx, token); err != nil {
			return err
		}
	}
	return h.vercel(ctx, token, http.MethodPost, "/v13/deployments?forceNew=1", map[string]any{
		"name": "octo-sts", "deploymentId": h.Config.DeploymentID, "target": "production",
	}, nil)
}

func (h *Handler) envPath() string {
	return "/v10/projects/" + url.PathEscape(h.Config.ProjectID) + "/env"
}

func (h *Handler) saveVariable(ctx context.Context, token string, v variable) error {
	return h.vercel(ctx, token, http.MethodPost, h.envPath()+"?upsert=true", map[string]any{
		"key": v.key, "value": v.value, "type": v.kind, "target": []string{"production", "preview"},
	}, nil)
}

// removeKeyVariable is needed with KMS, because octo-sts refuses to start with
// two key sources.
func (h *Handler) removeKeyVariable(ctx context.Context, token string) error {
	env := h.envPath()
	var list struct {
		Envs []struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"envs"`
	}
	if err := h.vercel(ctx, token, http.MethodGet, env, nil, &list); err != nil {
		return err
	}
	for _, e := range list.Envs {
		if e.Key == keyVariable {
			if err := h.vercel(ctx, token, http.MethodDelete, env+"/"+url.PathEscape(e.ID), nil, nil); err != nil {
				return fmt.Errorf("removing the old key variable: %w", err)
			}
		}
	}
	return nil
}

// vercelCLIClientID is Vercel's public client ID for OIDC policies.
const vercelCLIClientID = "cl_HYyOPBNtFMfHhaUn9L4QPfTZz6TP47bp"

func (h *Handler) vercelToken(ctx context.Context) (string, error) {
	if h.Config.Connector == "" && h.Config.VercelToken != "" {
		return h.Config.VercelToken, nil
	}
	identity, err := h.Identity()
	if err != nil {
		return "", err
	}
	if h.Config.Connector != "" {
		return h.connectorToken(ctx, identity)
	}
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":            {vercelCLIClientID},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:id_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"team_id_or_slug":      {h.Config.TeamID},
		"policy_id":            {h.Config.PolicyID},
		"subject_token":        {identity},
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	if err := h.do(ctx, http.MethodPost, h.VercelAPI+"/login/oauth/token", header, strings.NewReader(form.Encode()), &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errors.New("no access token in the response")
	}
	return out.AccessToken, nil
}

// connectorToken asks Vercel Connect for the token a connector holds. The
// connector must be attached to this project. This is the request that
// @vercel/connect's getToken makes; there is no Go SDK.
func (h *Handler) connectorToken(ctx context.Context, identity string) (string, error) {
	params := map[string]any{"subject": map[string]string{"type": "app"}}
	connector, scope, _ := strings.Cut(h.Config.Connector, "#")
	if scope != "" {
		params["scopes"] = []string{scope}
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := h.vercel(ctx, identity, http.MethodPost, "/v1/connect/token/"+url.PathEscape(connector), params, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("no token in the connector's response")
	}
	return out.Token, nil
}

func (h *Handler) vercel(ctx context.Context, token, method, path string, body, out any) error {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	header := http.Header{"Authorization": {"Bearer " + token}}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = strings.NewReader(string(raw))
		header.Set("Content-Type", "application/json")
	}
	return h.do(ctx, method, h.VercelAPI+path+sep+"teamId="+url.QueryEscape(h.Config.TeamID), header, reader, out)
}

// do reports a failed request by status and Vercel's error code only. Bodies
// can hold keys and tokens, and so can URLs, so neither is logged.
func (h *Handler) do(ctx context.Context, method, target string, header http.Header, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header = header
	resp, err := h.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("%s request failed: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct {
				Code         string `json:"code"`
				InvalidToken bool   `json:"invalidToken"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return &statusError{req.URL.Host, resp.StatusCode, e.Error.Code, e.Error.InvalidToken}
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("unreadable response from " + req.URL.Host)
	}
	return nil
}

type statusError struct {
	host   string
	status int
	code   string

	invalidToken bool
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s answered %d %s", e.host, e.status, e.code)
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
