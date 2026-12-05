// transparenz-server-oss — Open-source CRA/NIS2 compliance reporting server.
//
// SPDX-FileCopyrightText: 2026 Vincent Palmer
// SPDX-License-Identifier: AGPL-3.0-only
// This is the open-source edition. The commercial edition adds:
// ENISA submission, Greenbone integration, SBOM webhooks, telemetry,
// PDF reports, signing key management, and per-org rate limiting.
package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/vincents-ai/transparenz-server-oss/internal/readiness"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/spf13/cobra"
	apiPkg "github.com/vincents-ai/transparenz-server-oss/internal/api"
	"github.com/vincents-ai/transparenz-server-oss/internal/api/rest"
	"github.com/vincents-ai/transparenz-server-oss/internal/config"
	"github.com/vincents-ai/transparenz-server-oss/pkg/interfaces"
	"github.com/vincents-ai/transparenz-server-oss/pkg/jobs"
	"github.com/vincents-ai/transparenz-server-oss/pkg/middleware"
	"github.com/vincents-ai/transparenz-server-oss/pkg/repository"
	"github.com/vincents-ai/transparenz-server-oss/pkg/services"
	"go.uber.org/zap"
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "transparenz-server-oss",
		Short: "Open-source EU CRA/NIS2 compliance reporting server",
		Run: func(cmd *cobra.Command, args []string) {
			runServer()
		},
	}

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func runServer() {
	cfg, err := config.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	logger, err := config.InitLogger(cfg.LogLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to init logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync() //nolint:errcheck

	db, err := config.InitDB(cfg.DatabaseURL)
	if err != nil {
		logger.Fatal("failed to initialize database", zap.Error(err))
	}

	// Repositories
	scanRepo := repository.NewScanRepository(db)
	sbomRepo := repository.NewSbomRepository(db)
	scanVulnRepo := repository.NewScanVulnerabilityRepository(db)
	vulnRepo := repository.NewVulnerabilityRepository(db)
	vulnFeedRepo := repository.NewVulnerabilityFeedRepository(db)
	eventRepo := repository.NewComplianceEventRepository(db)
	slaRepo := repository.NewSlaTrackingRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	vexStmtRepo := repository.NewVexStatementRepository(db)
	vexPubRepo := repository.NewVexPublicationRepository(db)
	disclosureRepo := repository.NewVulnerabilityDisclosureRepository(db)
	enisaSubRepo := repository.NewEnisaSubmissionRepository(db)
	grcRepo := repository.NewGRCMappingRepository(db)
	nis2Repo := repository.NewNIS2Repository(db)

	// Jobs
	jobQueue := jobs.NewJobQueue(db, logger, 5*time.Second)

	// Services
	alertHub := services.NewAlertHub(logger)
	signingService := services.NewSigningService(db, logger, "./keys")
	csafGenerator := services.NewCSAFGeneratorWithOrg(vulnRepo, vulnFeedRepo, slaRepo, orgRepo).
		WithScanVulnerabilityRepository(scanVulnRepo).
		WithEnisaSubmissionRepository(enisaSubRepo)
	enisaService := services.NewENISAService(orgRepo, enisaSubRepo, eventRepo, csafGenerator, nil, alertHub, logger, cfg.ENISATimeout, cfg.ENISARetryInterval, cfg.ENISAMaxRetries)

	scanWorker := services.NewScanWorker(
		scanRepo, vulnRepo, vulnFeedRepo, sbomRepo,
		jobQueue, logger, nil, scanVulnRepo,
	)
	if cfg.VulnzDisabled {
		logger.Info("VULNZ integration disabled (VULNZ_DISABLED=true): skipping vulnerability matcher and feed sync")
	} else {
		vulnzMatcher := services.NewVulnzMatcher(vulnFeedRepo, logger)
		scanWorker.SetVulnzMatcher(vulnzMatcher)
		logger.Info("VULNZ matcher enabled")

		vulnzSyncService := services.NewVulnzSyncService(
			vulnFeedRepo,
			services.NewRealVulnzFeedSource(),
			cfg.VulnzSyncInterval,
			logger,
		)
		go vulnzSyncService.Start(context.Background())
		logger.Info("VULNZ feed sync service started", zap.Duration("interval", cfg.VulnzSyncInterval))
	}
	go scanWorker.Start(context.Background())

	// Background worker health monitoring
	healthRegistry := services.NewHealthRegistry(logger)
	healthRegistry.Register(scanWorker.TickWorker())

	scanService := services.NewScanService(scanRepo, sbomRepo, scanWorker)

	vexService := services.NewVEXService(vexStmtRepo, vexPubRepo, vulnFeedRepo, vulnRepo, db, logger, csafGenerator, enisaService)
	disclosureService := services.NewDisclosureService(disclosureRepo)
	nis2Service := services.NewNIS2Service(nis2Repo)

	slaCalculator := services.NewSlaCalculator(vulnRepo, slaRepo, orgRepo, enisaService, db, logger, 0).
		WithEnisaSubmissionRepository(enisaSubRepo)
	healthRegistry.Register(slaCalculator.TickWorker())
	go slaCalculator.Start(context.Background())

	// Retry failed ENISA/CSIRT submissions (transient 5xx/429/network errors).
	// Matches the proprietary server's wiring; without this, failed regulatory
	// submissions are never retried in the OSS product.
	go enisaService.StartRetryWorker(context.Background())

	// Handlers
	scanHandler := rest.NewScanHandlerWithVulns(scanService, scanVulnRepo, logger)
	// No telemetry service is wired in this distribution, so the handler
	// receives nil and simply skips emitting upload events.
	sbomHandler := rest.NewSbomHandler(sbomRepo, int64(cfg.MaxSBOMSize), nil, alertHub).WithOrgRepo(orgRepo)
	vulnHandler := rest.NewVulnerabilityHandler(vulnRepo, grcRepo)
	complianceHandler := rest.NewComplianceHandler(slaRepo, vulnRepo, eventRepo, orgRepo, grcRepo, logger)
	orgHandler := rest.NewOrganizationHandler(orgRepo, logger)

	// ENISA: use OSS stub as submitter (no-op), repo for read-only
	enisaHandler := rest.NewENISAHandler(interfaces.ENISASubmitter(enisaService), enisaSubRepo, logger)

	alertHandler := rest.NewAlertHandler(alertHub, cfg.JWTSecret)
	disclosureHandler := rest.NewDisclosureHandler(disclosureService, logger)
	feedStatusHandler := rest.NewFeedStatusHandler(vulnFeedRepo)
	csafProviderHandler := rest.NewCSAFProviderHandler(enisaSubRepo, orgRepo, csafGenerator, logger, "")
	csafFeedHandler := rest.NewCSAFFeedIngestionHandler(vulnFeedRepo, logger)
	vexHandler := rest.NewVEXHandler(vexService, vexStmtRepo, logger)
	auditHandler := rest.NewAuditHandler(signingService)
	exportHandler := rest.NewExportHandler(eventRepo, orgRepo, sbomRepo, grcRepo)
	nis2Handler := rest.NewNIS2Handler(nis2Service, logger)

	// Router
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()

	// Middleware stack
	router.Use(rest.ErrorRecoveryMiddleware(logger))
	router.Use(middleware.SecureHeaders())
	router.Use(middleware.DefaultBodyLimit())
	router.Use(middleware.RequestIDMiddleware())
	router.Use(config.LoggingMiddleware(logger))

	// CORS
	router.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.CORSAllowedOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	// Health endpoint (RFC 7807 ProblemDetail format)
	router.GET("/health", func(c *gin.Context) {
		sqlDB, err := db.DB()
		if err != nil || sqlDB.Ping() != nil {
			c.Header("Content-Type", "application/problem+json")
			c.JSON(http.StatusServiceUnavailable, gin.H{"type": "about:blank", "title": "Service Unavailable", "status": 503, "detail": "database unreachable"})
			return
		}
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusOK, gin.H{"type": "about:blank", "title": "OK", "status": 200, "detail": "service is healthy"})
	})

	router.GET("/readyz", func(c *gin.Context) {
		// Delegates to internal/readiness, shared with the BDD harness so the two
		// copies of this endpoint cannot drift apart again. It previously returned
		// 200 unconditionally there and the harness carried a stub, which is how a
		// readiness step came to pass without testing anything.
		sqlDB, err := db.DB()
		if err != nil {
			c.Header("Content-Type", "application/problem+json")
			c.JSON(503, gin.H{"type": "about:blank", "title": "Service Unavailable",
				"status": 503, "detail": "database handle unavailable"})
			return
		}
		res := readiness.Evaluate(c.Request.Context(), &readiness.Checker{
			DB: sqlDB, Health: healthRegistry,
		})
		if !res.Ready {
			c.Header("Content-Type", "application/problem+json")
			c.JSON(res.HTTPStatus(), healthRegistrySummary(healthRegistry, res))
			return
		}
		c.JSON(res.HTTPStatus(), gin.H{"status": "service is ready"})
	})

	// Metrics endpoint (minimal — Prometheus metrics require commercial edition)
	router.GET("/metrics", metricsAuth(cfg), func(c *gin.Context) {
		c.Header("Content-Type", "text/plain")
		c.String(http.StatusOK, "# transparenz-server-oss metrics\n# Prometheus metrics require the commercial edition\n")
	})

	// Authenticated API routes
	api := router.Group("/api")
	api.Use(middleware.JWTMiddleware(cfg.JWTSecret))
	api.Use(middleware.TenantMiddleware())
	api.Use(middleware.ParseOrgIDMiddleware())

	{
		api.POST("/scan", scanHandler.CreateScan)
		api.GET("/scans", scanHandler.ListScans)
		api.GET("/scans/:id/vulnerabilities", scanHandler.GetScanVulnerabilities)

		api.POST("/sboms/upload", sbomHandler.Upload)
		api.GET("/sboms", sbomHandler.List)
		// Whether each SBOM has been scanned since the feed last changed: a green
		// compliance status cannot say that on its own.
		api.GET("/sboms/freshness", sbomHandler.Freshness)
		api.GET("/sboms/:id", sbomHandler.GetByID)
		api.GET("/sboms/:id/download", sbomHandler.Download)
		api.DELETE("/sboms/:id", sbomHandler.Delete)

		api.GET("/vulnerabilities", vulnHandler.ListVulnerabilities)
		api.GET("/vulnerabilities/:cve", vulnHandler.GetVulnerability)

		api.GET("/compliance/status", complianceHandler.GetComplianceStatus)
		api.GET("/compliance/sla", complianceHandler.ListSlaTracking)

		api.GET("/orgs/support-period", orgHandler.GetSupportPeriod)

		// ENISA read-only (submission is commercial only)
		api.GET("/enisa/submissions", enisaHandler.ListSubmissions)
		api.GET("/enisa/submissions/:id", enisaHandler.GetSubmission)
		api.GET("/enisa/submissions/:id/download", enisaHandler.DownloadSubmission)
		// ENISA submit stub: returns 403 in OSS (commercial feature)
		api.POST("/enisa/submit", func(c *gin.Context) {
			apiPkg.Forbidden(c, "ENISA submission requires the commercial edition of transparenz-server")
		})

		// NIS2 Art. 23 report lifecycle (minimal internal wiring).
		// Lifecycle only: no final reporting-template / national-annex fields.
		api.POST("/nis2/reports", nis2Handler.CreateReport)
		api.GET("/nis2/reports", nis2Handler.ListReports)
		api.GET("/nis2/reports/:id", nis2Handler.GetReport)
		api.POST("/nis2/reports/:id/transition", nis2Handler.TransitionReport)
		api.POST("/nis2/reports/:id/awareness", nis2Handler.SetAwareness)
		api.POST("/nis2/reports/:id/submissions", nis2Handler.RecordSubmission)
		api.POST("/nis2/reports/:id/submissions/:stage/ack", nis2Handler.AcknowledgeSubmission)
		api.POST("/nis2/reports/:id/submissions/:stage/triage", nis2Handler.TriageSubmission)
		// Draft (non-binding) template payloads (Ares 2026-10961481 extracted annex).
		// No ENISA submission, no final/adopted template claims.
		api.PUT("/nis2/reports/:id/draft-payloads/:stage", nis2Handler.UpsertDraftPayload)
		api.GET("/nis2/reports/:id/draft-payloads/:stage", nis2Handler.GetDraftPayload)
		api.GET("/nis2/reports/:id/draft-payloads/:stage/export", nis2Handler.ExportDraftPayload)

		api.GET("/alerts/stream", alertHandler.StreamAlerts)

		api.POST("/disclosures", disclosureHandler.CreateDisclosure)
		api.GET("/disclosures", disclosureHandler.ListDisclosures)
		api.GET("/disclosures/sla-compliance", disclosureHandler.CheckSLACompliance)
		api.GET("/disclosures/:id", disclosureHandler.GetDisclosure)
		api.PUT("/disclosures/:id/status", disclosureHandler.UpdateStatus)

		api.GET("/feeds/status", feedStatusHandler.GetStatus)

		api.GET("/csaf/provider-metadata.json", csafProviderHandler.GetProviderMetadata)
		api.GET("/csaf/advisories", csafProviderHandler.ListAdvisories)
		api.GET("/csaf/advisories/:id", csafProviderHandler.GetAdvisory)
		api.GET("/csaf/changes.csv", csafProviderHandler.GetChanges)

		api.POST("/vex", vexHandler.CreateVEX)
		api.GET("/vex", vexHandler.ListVEX)

		api.GET("/audit/verify", auditHandler.VerifyAuditChain)
	}

	// Admin routes
	admin := api.Group("/")
	admin.Use(middleware.RequireRole("admin"))
	{
		admin.PUT("/orgs/support-period", orgHandler.UpdateSupportPeriod)
		admin.POST("/csaf/feeds/ingest", csafFeedHandler.IngestFeed)
	}

	// Compliance officer routes
	compliance := api.Group("/")
	compliance.Use(middleware.RequireRole("admin", "compliance_officer"))
	{
		compliance.POST("/compliance/exploited", complianceHandler.ReportExploitedVulnerability)
		compliance.GET("/export/audit", exportHandler.ExportAudit)
		compliance.GET("/export/enriched-sbom/:sbom_id", exportHandler.ExportEnrichedSBOM)
		compliance.POST("/vex/:id/approve", vexHandler.ApproveVEX)
		compliance.POST("/vex/:id/publish", vexHandler.PublishVEX)
	}

	// Start server
	addr := fmt.Sprintf(":%s", cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("starting transparenz-server-oss", zap.String("addr", addr))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("server failed", zap.Error(err))
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("shutting down server...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		logger.Fatal("server forced shutdown", zap.Error(err))
	}
	logger.Info("server exited")
}

// metricsAuth provides basic auth for the /metrics endpoint.
func metricsAuth(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, pass, ok := c.Request.BasicAuth()
		metricsPass := cfg.MetricsPassword
		if metricsPass == "" {
			metricsPass = "metrics"
		}
		if !ok || user != "metrics" || pass != metricsPass {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

// healthRegistrySummary renders the problem body for a not-ready result,
// preserving the health registry's own summary when it provides one.
func healthRegistrySummary(reg *services.HealthRegistry, res readiness.Result) gin.H {
	body := gin.H{"type": "about:blank", "title": "Service Unavailable",
		"status": res.HTTPStatus(), "detail": res.Detail}
	if reg != nil {
		if s := reg.Summary(); len(s) > 0 {
			return s
		}
	}
	return body
}
