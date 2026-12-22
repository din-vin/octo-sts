// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	stateCookie = "octosts_setup_state"
	githubAPI   = "https://api.github.com"
)

type pageData struct {
	Domain     string
	Configured bool
	AppID      string
	IssuerID   string
	Error      string
	Notice     string
}

type manifestConversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	HTMLURL       string `json:"html_url"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	port := os.Getenv("PORT")
	if port == "" {
		log.Panic("PORT is required")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /setup", handleSetup)
	mux.HandleFunc("GET /setup/", handleSetup)
	mux.HandleFunc("POST /setup/start", handleStart)
	mux.HandleFunc("GET /setup/callback", handleCallback)
	mux.HandleFunc("GET /setup/installed", handleInstalled)
	mux.HandleFunc("GET /healthcheck", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Panic(err)
		}
	}()
	<-ctx.Done()
	shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	_ = srv.Shutdown(shutdown)
}

func handleSetup(w http.ResponseWriter, r *http.Request) {
	render(w, pageData{
		Domain:     stsDomain(r),
		Configured: strings.EqualFold(os.Getenv("KMS_PROVIDER"), "vercel") && os.Getenv("GITHUB_APP_IDS") != "" && os.Getenv("GITHUB_APP_IDS") != "1" && os.Getenv("KMS_KEYS") != "",
		AppID:      os.Getenv("GITHUB_APP_IDS"),
		IssuerID:   os.Getenv("KMS_KEYS"),
		Error:      r.URL.Query().Get("error"),
		Notice:     r.URL.Query().Get("notice"),
	})
}

func handleStart(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	owner := strings.TrimSpace(r.FormValue("owner"))
	if name == "" {
		http.Redirect(w, r, "/setup?error=name", http.StatusSeeOther)
		return
	}

	state, err := randomState()
	if err != nil {
		http.Error(w, "could not start setup", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookie,
		Value:    state,
		Path:     "/setup",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})

	base := publicBase(r)
	manifest := map[string]any{
		"name":            name,
		"url":             base,
		"public":          false,
		"redirect_url":    base + "/setup/callback",
		"setup_url":       base + "/setup/installed",
		"setup_on_update": true,
		"hook_attributes": map[string]any{
			"url":    base + "/webhook",
			"active": true,
		},
		"default_permissions": octoSTSPermissions(),
		"default_events":      []string{"push", "pull_request", "check_suite", "check_run"},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		http.Error(w, "could not build manifest", http.StatusInternalServerError)
		return
	}

	action := "https://github.com/settings/apps/new?state=" + url.QueryEscape(state)
	if owner != "" {
		action = "https://github.com/organizations/" + url.PathEscape(owner) + "/settings/apps/new?state=" + url.QueryEscape(state)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html><body>
<form id="manifest" method="post" action="%s">
<input type="hidden" name="manifest" value="%s">
</form>
<script>document.getElementById("manifest").submit()</script>
<p>Redirecting to GitHub…</p>
</body></html>`, template.HTMLEscapeString(action), template.HTMLEscapeString(string(raw)))
}

func handleCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie(stateCookie)
	if err != nil || cookie.Value == "" || cookie.Value != state || code == "" {
		http.Redirect(w, r, "/setup?error=state", http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: "", Path: "/setup", MaxAge: -1})

	app, err := convertManifest(r.Context(), code)
	if err != nil {
		log.Printf("manifest conversion failed: %v", err)
		http.Redirect(w, r, "/setup?error=conversion", http.StatusSeeOther)
		return
	}

	issuerID, err := importGitHubKey(r.Context(), app)
	if err != nil {
		log.Printf("kms import failed: %v", err)
		http.Redirect(w, r, "/setup?error=kms", http.StatusSeeOther)
		return
	}
	if err := grantIssuer(r.Context(), issuerID); err != nil {
		log.Printf("kms grant failed: %v", err)
	}
	if err := storeRuntimeConfig(r.Context(), app, issuerID); err != nil {
		log.Printf("store config failed: %v", err)
		http.Redirect(w, r, "/setup?error=store", http.StatusSeeOther)
		return
	}
	if err := redeploy(r.Context()); err != nil {
		log.Printf("redeploy failed: %v", err)
		http.Redirect(w, r, "/setup?error=redeploy", http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, app.HTMLURL+"/installations/new", http.StatusSeeOther)
}

func handleInstalled(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/setup?notice=installed", http.StatusSeeOther)
}

func convertManifest(ctx context.Context, code string) (*manifestConversion, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, githubAPI+"/app-manifests/"+url.PathEscape(code)+"/conversions", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "octo-sts-setup")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github conversion status %d", resp.StatusCode)
	}
	var app manifestConversion
	if err := json.NewDecoder(resp.Body).Decode(&app); err != nil {
		return nil, err
	}
	if app.ID == 0 || app.PEM == "" {
		return nil, fmt.Errorf("github conversion missing credentials")
	}
	return &app, nil
}

func importGitHubKey(ctx context.Context, app *manifestConversion) (string, error) {
	projectID := os.Getenv("OCTOSTS_VERCEL_PROJECT_ID")
	if projectID == "" {
		projectID = os.Getenv("VERCEL_PROJECT_ID")
	}
	body := map[string]any{
		"name":      fmt.Sprintf("octo-sts-%d", app.ID),
		"algorithm": "RS256",
		"importKey": app.PEM,
	}
	if projectID != "" {
		body["policy"] = map[string]any{
			"kind":         "project-grant",
			"projectId":    projectID,
			"environments": []string{"production", "preview"},
		}
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := vercelJSON(ctx, http.MethodPost, "/v1/kms/issuers", body, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", fmt.Errorf("kms import returned no issuer id")
	}
	return out.ID, nil
}

func grantIssuer(ctx context.Context, issuerID string) error {
	projectID := os.Getenv("OCTOSTS_VERCEL_PROJECT_ID")
	if projectID == "" {
		projectID = os.Getenv("VERCEL_PROJECT_ID")
	}
	if projectID == "" {
		return fmt.Errorf("OCTOSTS_VERCEL_PROJECT_ID is required")
	}
	body := map[string]any{
		"kind":         "project-grant",
		"projectId":    projectID,
		"environments": []string{"production", "preview"},
	}
	return vercelJSON(ctx, http.MethodPost, "/v1/kms/issuers/"+issuerID+"/policies", body, nil)
}

func storeRuntimeConfig(ctx context.Context, app *manifestConversion, issuerID string) error {
	projectID := os.Getenv("OCTOSTS_VERCEL_PROJECT_ID")
	if projectID == "" {
		projectID = os.Getenv("VERCEL_PROJECT_ID")
	}
	vars := []map[string]any{
		envVar("GITHUB_APP_IDS", fmt.Sprintf("%d", app.ID), "encrypted"),
		envVar("KMS_PROVIDER", "vercel", "plain"),
		envVar("KMS_KEYS", issuerID, "encrypted"),
		envVar("GITHUB_WEBHOOK_SECRET", app.WebhookSecret, "encrypted"),
	}
	for _, item := range vars {
		if err := upsertEnv(ctx, projectID, item); err != nil {
			return err
		}
	}
	// The PEM never lands in Vercel env. Remove any leftover placeholder key.
	_ = vercelJSON(ctx, http.MethodDelete, "/v9/projects/"+projectID+"/env/APP_SECRET_CERTIFICATE_ENV_VAR", nil, nil)
	return nil
}

func envVar(key, value, typ string) map[string]any {
	return map[string]any{
		"key":    key,
		"value":  value,
		"type":   typ,
		"target": []string{"production", "preview"},
	}
}

func upsertEnv(ctx context.Context, projectID string, item map[string]any) error {
	err := vercelJSON(ctx, http.MethodPost, "/v10/projects/"+projectID+"/env?upsert=true", item, nil)
	if err == nil {
		return nil
	}
	return vercelJSON(ctx, http.MethodPost, "/v9/projects/"+projectID+"/env", item, nil)
}

func redeploy(ctx context.Context) error {
	hook := os.Getenv("OCTOSTS_VERCEL_DEPLOY_HOOK")
	if hook == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("deploy hook status %d", resp.StatusCode)
	}
	return nil
}

func vercelJSON(ctx context.Context, method, path string, body any, out any) error {
	token := os.Getenv("OCTOSTS_VERCEL_TOKEN")
	if token == "" {
		return fmt.Errorf("OCTOSTS_VERCEL_TOKEN is required")
	}
	teamID := os.Getenv("OCTOSTS_VERCEL_TEAM_ID")
	u := "https://api.vercel.com" + path
	if teamID != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		u += sep + "teamId=" + url.QueryEscape(teamID)
	}

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("vercel %s %s: status %d", method, path, resp.StatusCode)
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func octoSTSPermissions() map[string]string {
	return map[string]string{
		"actions":                        "write",
		"administration":                 "read",
		"checks":                         "write",
		"contents":                       "write",
		"deployments":                    "write",
		"discussions":                    "write",
		"environments":                   "write",
		"issues":                         "write",
		"metadata":                       "read",
		"packages":                       "write",
		"pages":                          "write",
		"pull_requests":                  "write",
		"repository_projects":            "write",
		"secret_scanning_alerts":         "write",
		"security_events":                "write",
		"statuses":                       "write",
		"workflows":                      "write",
		"members":                        "write",
		"organization_administration":    "write",
		"organization_api_insights":      "read",
		"organization_custom_org_roles":  "write",
		"organization_custom_properties": "read",
		"organization_custom_roles":      "write",
		"organization_events":            "read",
		"organization_projects":          "write",
	}
}

func publicBase(r *http.Request) string {
	if domain := os.Getenv("STS_DOMAIN"); domain != "" {
		return "https://" + domain
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") == "" {
		scheme = "http"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}
	return scheme + "://" + r.Host
}

func stsDomain(r *http.Request) string {
	if domain := os.Getenv("STS_DOMAIN"); domain != "" {
		return domain
	}
	return r.Host
}

func randomState() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func render(w http.ResponseWriter, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := setupPage.Execute(w, data); err != nil {
		log.Printf("render setup page: %v", err)
	}
}

var setupPage = template.Must(template.New("setup").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Create the Octo STS GitHub App</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; font-family: "Iowan Old Style", "Palatino Linotype", Palatino, serif;
      background:
        radial-gradient(1200px 600px at 10% -10%, #3b2a14 0%, transparent 55%),
        radial-gradient(900px 500px at 110% 10%, #1b3a4a 0%, transparent 50%),
        #0d1110;
      color: #f4efe6;
    }
    main { max-width: 760px; margin: 0 auto; padding: 56px 24px 80px; }
    .eyebrow { letter-spacing: .18em; text-transform: uppercase; font: 600 12px/1 ui-sans-serif, system-ui; color: #d7b27a; }
    h1 { font-size: clamp(2.2rem, 5vw, 3.6rem); line-height: .95; margin: 14px 0 16px; }
    p { color: #cfc6b8; line-height: 1.6; }
    .card {
      margin-top: 28px; padding: 24px; border: 1px solid #3a342c; border-radius: 22px;
      background: rgba(18, 20, 18, .78); backdrop-filter: blur(10px);
    }
    label { display: block; font: 600 13px/1 ui-sans-serif, system-ui; margin: 0 0 8px; color: #efe4d2; }
    input {
      width: 100%; margin-bottom: 16px; padding: 12px 14px; border-radius: 12px;
      border: 1px solid #4a433a; background: #141714; color: #f4efe6; font: 16px ui-sans-serif, system-ui;
    }
    button {
      appearance: none; border: 0; border-radius: 999px; padding: 12px 18px;
      background: #e2b15a; color: #1a140c; font: 700 14px ui-sans-serif, system-ui; cursor: pointer;
    }
    .status { display: grid; gap: 8px; margin-top: 18px; font: 14px ui-sans-serif, system-ui; }
    .ok { color: #9ddeb4; }
    .err { color: #ffb4a8; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #f0d7a8; }
  </style>
</head>
<body>
  <main>
    <div class="eyebrow">Octo STS · {{.Domain}}</div>
    <h1>Create the GitHub App and keep the key in Vercel KMS.</h1>
    <p>This page starts GitHub’s app-manifest flow. After you confirm on GitHub, the callback imports the private key into Vercel KMS and stores only the App ID, issuer ID, and webhook secret. The PEM is never written to disk or shown in the browser.</p>
    {{if .Error}}<p class="err">Setup failed: {{.Error}}. Start again.</p>{{end}}
    {{if .Notice}}<p class="ok">The GitHub App is installed. Token exchange can use this deployment.</p>{{end}}
    <section class="card">
      {{if .Configured}}
      <div class="status">
        <div class="ok">This deployment already has a GitHub App.</div>
        <div>App ID <code>{{.AppID}}</code></div>
        <div>KMS issuer <code>{{.IssuerID}}</code></div>
      </div>
      {{else}}
      <form method="post" action="/setup/start">
        <label for="name">App name</label>
        <input id="name" name="name" required maxlength="34" placeholder="octo-sts">
        <label for="owner">Organization login, or leave blank for your user account</label>
        <input id="owner" name="owner" placeholder="my-org">
        <button type="submit">Create on GitHub</button>
      </form>
      {{end}}
    </section>
  </main>
</body>
</html>`))
