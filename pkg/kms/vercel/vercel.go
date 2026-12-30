// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package vercel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

const defaultAPIBase = "https://api.vercel.com/v1"

type signingMethodVercel struct {
	ctx    context.Context
	client *http.Client
	base   string
	token  func() (string, error)
}

func (s *signingMethodVercel) Verify(string, string, any) error {
	return errors.New("not implemented")
}

func (s *signingMethodVercel) Sign(signingString string, ikey any) (string, error) {
	issuerID, ok := ikey.(string)
	if !ok {
		return "", fmt.Errorf("invalid key reference type: %T", ikey)
	}
	oidc, err := s.token()
	if err != nil {
		return "", err
	}

	body, err := json.Marshal(map[string]string{
		"message": base64.StdEncoding.EncodeToString([]byte(signingString)),
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, s.base+"/kms/issuers/"+issuerID+"/sign/message", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+oidc)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("vercel kms sign: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vercel kms sign: status %d", resp.StatusCode)
	}

	var out struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("vercel kms sign: decode response: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(out.Signature)
	if err != nil {
		return "", fmt.Errorf("vercel kms sign: decode signature: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *signingMethodVercel) Alg() string { return "RS256" }

// Provider signs GitHub App JWTs with a Vercel KMS issuer.
type Provider struct {
	ctx    context.Context
	client *http.Client
	base   string
	issuer string
	token  func() (string, error)
}

func NewProvider(ctx context.Context, issuerID string) (*Provider, error) {
	if strings.TrimSpace(issuerID) == "" {
		return nil, errors.New("vercel kms issuer id is required")
	}
	return &Provider{
		ctx:    context.WithoutCancel(ctx),
		client: &http.Client{Timeout: 15 * time.Second},
		base:   apiBase(),
		issuer: issuerID,
		token:  oidcToken,
	}, nil
}

func (p *Provider) Sign(claims jwt.Claims) (string, error) {
	method := &signingMethodVercel{
		ctx:    p.ctx,
		client: p.client,
		base:   p.base,
		token:  p.token,
	}
	return jwt.NewWithClaims(method, claims).SignedString(p.issuer)
}

func (p *Provider) Close() error { return nil }

func apiBase() string {
	if base := strings.TrimRight(os.Getenv("VERCEL_KMS_API_BASE"), "/"); base != "" {
		return base
	}
	if region := os.Getenv("VERCEL_REGION"); region != "" {
		return "https://api-" + region + ".vercel.com/v1"
	}
	return defaultAPIBase
}

// oidcTokenHeader carries the deployment's identity on every request that
// Vercel routes to a function. Builds and daemons get it from the environment
// or a file instead.
const oidcTokenHeader = "X-Vercel-Oidc-Token"

// requestToken is the most recent identity token Vercel sent. ghinstallation
// signs without a request context, so the token cannot be passed down to Sign.
// Every request in a deployment carries the same identity, and Vercel rotates
// the token, so the latest one is always the right one to use.
var requestToken atomic.Pointer[string]

// ObserveRequest records the deployment identity token from an incoming
// request, for signing. Call it before the request is handled.
func ObserveRequest(r *http.Request) {
	if token := strings.TrimSpace(r.Header.Get(oidcTokenHeader)); token != "" {
		requestToken.Store(&token)
	}
}

// IdentityToken returns the deployment's own Vercel OIDC token.
func IdentityToken() (string, error) { return oidcToken() }

func oidcToken() (string, error) {
	if token := requestToken.Load(); token != nil {
		return *token, nil
	}
	if path := os.Getenv("VERCEL_OIDC_TOKEN_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read VERCEL_OIDC_TOKEN_FILE: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", errors.New("VERCEL_OIDC_TOKEN_FILE is empty")
		}
		return token, nil
	}
	if token := strings.TrimSpace(os.Getenv("VERCEL_OIDC_TOKEN")); token != "" {
		return token, nil
	}
	return "", errors.New("no Vercel OIDC token in the request or environment")
}
