// Copyright 2024 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"chainguard.dev/go-grpc-kit/pkg/duplex"
	pboidc "chainguard.dev/sdk/proto/platform/oidc/v1"
	"github.com/chainguard-dev/clog"
	metrics "github.com/chainguard-dev/terraform-infra-common/pkg/httpmetrics"
	mce "github.com/chainguard-dev/terraform-infra-common/pkg/httpmetrics/cloudevents"
	cloudevents "github.com/cloudevents/sdk-go/v2"
	grpcprom "github.com/grpc-ecosystem/go-grpc-middleware/providers/prometheus"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"

	"github.com/octo-sts/app/pkg/appconfig"
	envConfig "github.com/octo-sts/app/pkg/envconfig"
	"github.com/octo-sts/app/pkg/ghinstall"
	"github.com/octo-sts/app/pkg/ghtransport"
	"github.com/octo-sts/app/pkg/kms"
	vercelkms "github.com/octo-sts/app/pkg/kms/vercel"
	"github.com/octo-sts/app/pkg/octosts"
	"github.com/octo-sts/app/pkg/provider"
	"github.com/octo-sts/app/pkg/register"
	"github.com/octo-sts/app/pkg/stickystore"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx = clog.WithLogger(ctx, clog.New(slog.Default().Handler()))

	baseCfg, err := envConfig.BaseConfig()
	if err != nil {
		log.Panicf("failed to process env var: %s", err)
	}
	appCfg, err := envConfig.AppConfig()
	if err != nil {
		log.Panicf("failed to process env var: %s", err)
	}
	provider.BlockPrivateIPs(baseCfg.OIDCBlockPrivateIPs)
	if err := octosts.ConfigurePolicyCache(baseCfg.PolicyCacheSize); err != nil {
		log.Panicf("failed to configure policy cache: %s", err)
	}

	if baseCfg.Metrics {
		go metrics.ServeMetrics()
		defer metrics.SetupTracer(ctx)()
	}

	// Capacity-aware routing: a shared QuotaStore is populated by the
	// transport tap (X-RateLimit-Remaining headers on every GitHub response)
	// and read by NewRoundRobinWithQuota. Cold start (no quota data yet)
	// safely falls back to the atomic-counter strategy. Check-run ownership
	// for checks:write policies is handled by the sticky store.
	quotaStore := ghinstall.NewQuotaStore(baseCfg.QuotaStaleAfter)
	quotaCfg := &ghinstall.QuotaConfig{
		Store:     quotaStore,
		SoftFloor: baseCfg.QuotaFloorSoft,
		HardFloor: baseCfg.QuotaFloorHard,
	}

	var router *ghinstall.OrgRouter
	var totalApps int
	var apps octosts.AppSet
	var kmsClosers []io.Closer
	if baseCfg.AppConfigFile != "" {
		router, totalApps, apps, kmsClosers, err = buildRouterFromYAML(ctx, baseCfg, quotaStore, quotaCfg)
		if err != nil {
			log.Panicf("failed to build router from YAML config: %v", err)
		}
	} else {
		router, totalApps, apps, kmsClosers, err = buildRouterFromEnv(ctx, baseCfg, quotaStore, quotaCfg)
		if err != nil {
			log.Panicf("failed to build router from env vars: %v", err)
		}
	}
	for _, c := range kmsClosers {
		defer c.Close() //nolint:errcheck // released at process shutdown
	}

	// Sticky store is shared across all org pools. Installation IDs are
	// globally unique within GitHub, so a single store has no key collisions
	// across orgs. Only enable when there are multiple apps in flight; with
	// one app there is nothing to balance.
	var sticky stickystore.Store
	if totalApps > 1 && baseCfg.StickyStore != "" {
		var closer io.Closer
		sticky, closer, err = stickystore.New(ctx, baseCfg)
		if err != nil {
			log.Panicf("failed to create sticky store: %v", err)
		}
		defer closer.Close()
	}

	var gatewayOpts []runtime.ServeMuxOption
	if strings.EqualFold(baseCfg.KMSProvider, kms.VERCEL) {
		gatewayOpts = append(gatewayOpts, observeVercelToken())
	}
	d := newDuplex(baseCfg.Port, baseCfg.Metrics, gatewayOpts...)

	var ceclient cloudevents.Client
	if baseCfg.Metrics && appCfg.EventingIngress != "" {
		ceclient, err = mce.NewClientHTTP("octo-sts", mce.WithTarget(ctx, appCfg.EventingIngress)...)
		if err != nil {
			log.Panicf("failed to create cloudevents client: %v", err)
		}
	} else if baseCfg.Metrics {
		clog.FromContext(ctx).Warn("EVENT_INGRESS_URI unset; exchange events will not be emitted")
	}

	pboidc.RegisterSecurityTokenServiceServer(d.Server, octosts.NewSecurityTokenServiceServer(router, sticky, apps, ceclient, appCfg.Domain, baseCfg.Metrics, baseCfg.GitHubBaseURL, appCfg.OrgPolicyRepo, appCfg.PolicyDir, baseCfg.AllowedIssuers, appCfg.RequireAppPin, appCfg.OrgPolicyOnly))
	if err := d.RegisterHandler(ctx, pboidc.RegisterSecurityTokenServiceHandlerFromEndpoint); err != nil {
		log.Panicf("failed to register gateway endpoint: %v", err)
	}

	if err := d.MUX.HandlePath(http.MethodGet, "/", func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		w.Header().Set("Content-Type", "application/json")
		s := `{"msg": "please check documentation for usage: https://github.com/octo-sts/app"}`
		if _, err := w.Write([]byte(s)); err != nil {
			log.Printf("Failed to write bytes back to client: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}); err != nil {
		log.Panicf("failed to register root GET handler: %v", err)
	}

	registration, err := register.Load()
	if err != nil {
		log.Panicf("failed to configure app registration: %v", err)
	}
	if registration != nil {
		h := &register.Handler{
			Config:    registration,
			Audience:  "https://" + appCfg.Domain,
			AppIDs:    baseCfg.AppIDs,
			KMSKeys:   baseCfg.KMSKeys,
			Identity:  vercelkms.IdentityToken,
			Client:    &http.Client{Timeout: 30 * time.Second},
			GitHubAPI: "https://api.github.com",
			VercelAPI: "https://api.vercel.com",
		}
		for _, path := range []string{"/apps", "/apps/check"} {
			if err := d.MUX.HandlePath(http.MethodPost, path, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
				vercelkms.ObserveRequest(r)
				h.ServeHTTP(w, r)
			}); err != nil {
				log.Panicf("failed to register app registration handler: %v", err)
			}
		}
	}

	// Register health check service
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(d.Server, healthServer)

	if err := d.ListenAndServe(ctx); err != nil {
		log.Panicf("ListenAndServe() = %v", err)
	}

	// This will block until a signal arrives.
	<-ctx.Done()
}

var serverMetrics = sync.OnceValue(func() *grpcprom.ServerMetrics {
	buckets := append(append([]float64{}, prometheus.DefBuckets...), 30, 60)
	m := grpcprom.NewServerMetrics(grpcprom.WithServerHandlingTimeHistogram(grpcprom.WithHistogramBuckets(buckets)))
	prometheus.MustRegister(m)
	return m
})

// observeVercelToken hands each REST request to the Vercel KMS signer before
// the exchange runs, because Vercel sends the identity it signs with as a
// request header. It adds no gRPC metadata.
func observeVercelToken() runtime.ServeMuxOption {
	return runtime.WithMetadata(func(_ context.Context, r *http.Request) metadata.MD {
		vercelkms.ObserveRequest(r)
		return nil
	})
}

func newDuplex(port int, enableMetrics bool, gatewayOpts ...runtime.ServeMuxOption) *duplex.Duplex {
	opts := []interface{}{grpc.WithTransportCredentials(insecure.NewCredentials())}
	if enableMetrics {
		opts = append(opts, grpc.ChainUnaryInterceptor(serverMetrics().UnaryServerInterceptor()))
	}
	for _, opt := range gatewayOpts {
		opts = append(opts, opt)
	}
	return duplex.New(port, opts...)
}

// buildPool builds an OrgPool from managers and their configured app IDs, choosing
// quota-aware round-robin when multiple apps are present and plain
// round-robin otherwise (no quota data to consult with a single app).
func buildPool(managers []ghinstall.Manager, appIDs map[int64]bool, quotaCfg *ghinstall.QuotaConfig) *ghinstall.OrgPool {
	var m ghinstall.Manager
	if len(managers) == 1 {
		m = ghinstall.NewRoundRobin(managers)
	} else {
		m = ghinstall.NewRoundRobinWithQuota(managers, quotaCfg)
	}
	return &ghinstall.OrgPool{M: m, AppCount: len(managers), AppIDs: appIDs, Quota: quotaCfg}
}

// buildRouterFromYAML loads the YAML config file and builds an OrgRouter
// with per-org app pools. The quotaStore is shared across every pool so
// the capacity-aware picker sees the full per-installation rate-limit
// state regardless of which org's pool issued the request. The returned
// closers release per-app KMS clients and must be closed at shutdown.
func buildRouterFromYAML(ctx context.Context, baseCfg *envConfig.EnvConfig, quotaStore *ghinstall.QuotaStore, quotaCfg *ghinstall.QuotaConfig) (*ghinstall.OrgRouter, int, octosts.AppSet, []io.Closer, error) {
	cfg, err := appconfig.Load(appconfig.WithConfigFilePath(baseCfg.AppConfigFile))
	if err != nil {
		return nil, 0, octosts.AppSet{}, nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, 0, octosts.AppSet{}, nil, err
	}

	var closers []io.Closer
	pools := make(map[string]*ghinstall.OrgPool, len(cfg.Orgs))
	totalApps := 0
	for _, org := range cfg.Orgs {
		managers := make([]ghinstall.Manager, 0, len(org.Apps))
		appIDs := make(map[int64]bool, len(org.Apps))
		for _, app := range org.Apps {
			var kmsClient kms.KMS
			if app.KMSKey != "" {
				kmsClient, err = kms.NewKMS(ctx, baseCfg.KMSProvider, app.KMSKey)
				if err != nil {
					return nil, 0, octosts.AppSet{}, closers, fmt.Errorf("could not create kms client for app %d: %w", app.AppID, err)
				}
				closers = append(closers, kmsClient)
			}
			atr, err := ghtransport.NewFromAppConfig(ctx, app, baseCfg, kmsClient, quotaStore)
			if err != nil {
				return nil, 0, octosts.AppSet{}, closers, err
			}
			m, err := ghinstall.NewWithBaseURL(atr, baseCfg.GitHubBaseURL)
			if err != nil {
				return nil, 0, octosts.AppSet{}, closers, err
			}
			managers = append(managers, m)
			appIDs[app.AppID] = true
		}
		pool := buildPool(managers, appIDs, quotaCfg)
		pool.OrgPolicyOnly = org.OrgPolicyOnly
		pools[org.Name] = pool
		totalApps += len(managers)
	}

	return ghinstall.NewOrgRouter(pools), totalApps, octosts.AppSet{Names: cfg.AppNames(), IDs: cfg.AppIDs()}, closers, nil
}

// buildRouterFromEnv creates an OrgRouter from legacy environment variables.
// All apps are placed in a wildcard pool that serves any org. The returned
// closers release per-app KMS clients and must be closed at shutdown.
func buildRouterFromEnv(ctx context.Context, baseCfg *envConfig.EnvConfig, quotaStore *ghinstall.QuotaStore, quotaCfg *ghinstall.QuotaConfig) (*ghinstall.OrgRouter, int, octosts.AppSet, []io.Closer, error) {
	var closers []io.Closer
	managers := make([]ghinstall.Manager, 0, len(baseCfg.AppIDs))
	// KMS-skipped apps are deliberately excluded: they can never mint tokens,
	// so a numeric pin naming one should fail as unconfigured.
	appIDs := make(map[int64]bool, len(baseCfg.AppIDs))
	for i, appID := range baseCfg.AppIDs {
		var kmsKey string
		var kmsClient kms.KMS
		if len(baseCfg.KMSKeys) > 0 {
			kmsKey = baseCfg.KMSKeys[i]
			if kmsKey == "" {
				log.Printf("skipping app %d: no KMS key configured", appID)
				continue
			}
			var err error
			kmsClient, err = kms.NewKMS(ctx, baseCfg.KMSProvider, kmsKey)
			if err != nil {
				return nil, 0, octosts.AppSet{}, closers, fmt.Errorf("could not create kms client for app %d: %w", appID, err)
			}
			closers = append(closers, kmsClient)
		}
		atr, err := ghtransport.New(ctx, appID, kmsKey, baseCfg, kmsClient, quotaStore)
		if err != nil {
			return nil, 0, octosts.AppSet{}, closers, err
		}
		m, err := ghinstall.NewWithBaseURL(atr, baseCfg.GitHubBaseURL)
		if err != nil {
			return nil, 0, octosts.AppSet{}, closers, err
		}
		managers = append(managers, m)
		appIDs[appID] = true
	}
	if len(managers) == 0 {
		return nil, 0, octosts.AppSet{}, closers, fmt.Errorf("no apps with valid KMS keys configured")
	}

	// appIDs is aliased into both the pool and the AppSet; both treat it as
	// read-only after construction.
	return ghinstall.NewOrgRouter(map[string]*ghinstall.OrgPool{
		ghinstall.WildcardOrg: buildPool(managers, appIDs, quotaCfg),
	}), len(managers), octosts.AppSet{IDs: appIDs}, closers, nil
}
