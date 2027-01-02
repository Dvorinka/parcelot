// parcelot-api runs the Parcelot control plane and trusted orchestration worker.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/api"
	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/buildinfo"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/jobs"
	"github.com/dvorinka/parcelot/internal/osvmirror"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/settings"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/telemetry"
)

const (
	workerShutdownTimeout = 25 * time.Second
	tracerShutdownTimeout = 10 * time.Second
)

func main() {
	if err := run(); err != nil {
		_, _ = os.Stderr.WriteString("parcelot-api: " + err.Error() + "\n")
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	egress.Install(cfg.OfflineMode)
	logger, err := zap.NewProduction()
	if err != nil {
		return err
	}
	defer func() { _ = logger.Sync() }()

	ctx := context.Background()
	st, err := store.OpenWithConfig(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return err
	}
	if err := st.Migrate(ctx, cfg.DatabaseURL); err != nil {
		st.Close()
		return err
	}
	// Apply persisted runtime setting overrides with precedence over ENV before
	// constructing long-lived server dependencies.
	bootstrapCipher, err := secrets.New(cfg.SecretKey)
	if err != nil {
		st.Close()
		return err
	}
	rows, err := st.ListInstanceSettings(ctx)
	if err != nil {
		st.Close()
		return err
	}
	if len(rows) > 0 {
		envOverrides := map[string]string{}
		keyOverrides := map[string]string{}
		for _, row := range rows {
			entry, ok := settings.Lookup(row.Key)
			if !ok || entry.BootstrapOnly {
				continue
			}
			value := row.Value
			if row.IsSecret {
				plain, decErr := bootstrapCipher.Decrypt(row.EncryptedValue, row.Nonce)
				if decErr != nil {
					st.Close()
					return fmt.Errorf("decrypt persisted setting %s: %w", row.Key, decErr)
				}
				value = plain
			}
			envOverrides[entry.Env] = value
			keyOverrides[row.Key] = value
		}
		effectiveCfg, loadErr := config.LoadWithOverrides(envOverrides)
		if loadErr != nil {
			st.Close()
			return fmt.Errorf("apply persisted runtime settings: %w", loadErr)
		}
		st.Close()
		cfg = effectiveCfg
		egress.Install(cfg.OfflineMode)
		st, err = store.OpenWithConfig(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
		if err != nil {
			return err
		}
		if err := st.Migrate(ctx, cfg.DatabaseURL); err != nil {
			st.Close()
			return err
		}
		if envStatus, syncErr := settings.SyncManagedEnv(cfg.EnvFile, keyOverrides); syncErr != nil {
			logger.Warn("managed ENV repair failed", zap.String("path", cfg.EnvFile), zap.Error(syncErr))
		} else {
			logger.Info("managed ENV reconciled from persisted settings", zap.String("path", envStatus.Path), zap.Int("overrides", len(keyOverrides)))
		}
	}
	defer st.Close()
	if err := bootstrapAdmin(ctx, st, cfg); err != nil {
		return err
	}
	cipher, err := secrets.New(cfg.SecretKey)
	if err != nil {
		return err
	}
	artifactStore, err := artifacts.OpenWithConfig(artifactConfig(cfg))
	if err != nil {
		return err
	}
	defer func() { _ = artifactStore.Close() }()
	status := artifactStore.Status()
	logger.Info("artifact storage configured",
		zap.String("default_backend", status.DefaultBackend),
		zap.Bool("control_plane_enabled", status.ControlPlaneEnabled),
		zap.Bool("object_store_enabled", status.ObjectStoreEnabled),
		zap.String("object_store_endpoint", status.ObjectStoreEndpoint),
		zap.String("object_store_bucket", status.ObjectStoreBucket),
	)
	tracer, err := telemetry.New(tracerConfig(cfg), logger)
	if err != nil {
		return err
	}
	srv := api.New(cfg, st, cipher, logger, artifactStore)
	if sentry := srv.SentryClient(); sentry != nil && sentry.Enabled() {
		defer sentry.Flush(3 * time.Second)
	}
	srv.SetTracer(tracer)
	if err := srv.EncryptLegacyNotificationURLs(context.Background()); err != nil {
		return err
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	workerDone := startJobWorker(ctx, cfg, st, logger, srv, tracer)
	mirrorDone, err := startOSVMirror(ctx, cfg, st, logger)
	if err != nil {
		return err
	}

	httpServer := newHTTPServer(cfg.HTTPAddr, srv.Engine)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	logger.Info("parcelot api listening",
		zap.String("addr", cfg.HTTPAddr),
		zap.String("instance_id", cfg.InstanceID),
		zap.String("region", cfg.Region),
		zap.Int("job_concurrency", cfg.JobConcurrency),
	)
	serveErr := httpServer.ListenAndServe()

	// Closing the store must wait until in-flight jobs and mirror writes finish.
	stopSignals()
	waitFor("job runner", workerDone, logger)
	waitFor("OSV mirror", mirrorDone, logger)
	tracerCtx, cancelTracer := context.WithTimeout(context.Background(), tracerShutdownTimeout)
	defer cancelTracer()
	_ = tracer.Shutdown(tracerCtx)

	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

func bootstrapAdmin(ctx context.Context, st *store.Store, cfg *config.Config) error {
	passwordHash, err := auth.HashPassword(cfg.BootstrapPass)
	if err != nil {
		return err
	}
	_, err = st.Bootstrap(ctx, cfg.BootstrapOrg, "Parcelot", cfg.BootstrapEmail, "Administrator", passwordHash)
	return err
}

func artifactConfig(cfg *config.Config) artifacts.Config {
	artifactCfg := artifacts.Config{
		DefaultStorage: cfg.ArtifactStorage,
		LocalDir:       cfg.ArtifactDir,
	}
	if cfg.ArtifactStorage == artifacts.StorageObjectStore ||
		cfg.ArtifactS3Bucket != "" || cfg.ArtifactS3Endpoint != "" {
		artifactCfg.S3 = &artifacts.S3Config{
			Endpoint:          cfg.ArtifactS3Endpoint,
			Bucket:            cfg.ArtifactS3Bucket,
			Region:            cfg.ArtifactS3Region,
			AccessKeyID:       cfg.ArtifactS3AccessKeyID,
			SecretAccessKey:   cfg.ArtifactS3SecretAccessKey,
			SessionToken:      cfg.ArtifactS3SessionToken,
			KeyPrefix:         cfg.ArtifactS3KeyPrefix,
			PathStyle:         cfg.ArtifactS3PathStyle,
			AllowInsecureHTTP: cfg.Env == "development" || cfg.ArtifactS3AllowInsecureHTTP,
			RequestTimeout:    cfg.ArtifactS3Timeout,
		}
	}
	return artifactCfg
}

func tracerConfig(cfg *config.Config) telemetry.Config {
	return telemetry.Config{
		ServiceName:        cfg.OTELServiceName,
		ServiceVersion:     buildinfo.Current().Version,
		Environment:        cfg.Env,
		OTLPEndpoint:       cfg.OTELEndpoint,
		OTLPTracesEndpoint: cfg.OTELTracesEndpoint,
		OTLPProtocol:       cfg.OTELProtocol,
		OTLPHeaders:        cfg.OTELHeaders,
		SampleRatio:        cfg.OTELSampleRatio,
		FlushInterval:      cfg.OTELFlushInterval,
	}
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func startJobWorker(ctx context.Context, cfg *config.Config, st *store.Store, logger *zap.Logger, srv *api.Server, tracer *telemetry.Tracer) <-chan struct{} {
	worker := jobs.NewWithOptions(st, logger, srv.ExecuteJob, cfg.JobPollInterval, jobs.HAOptions{
		InstanceID:         cfg.InstanceID,
		Region:             cfg.Region,
		Concurrency:        cfg.JobConcurrency,
		JobLeaseTTL:        cfg.JobLeaseTTL,
		SchedulerLeaseTTL:  cfg.SchedulerLeaseTTL,
		WorkerStaleAfter:   cfg.WorkerStaleAfter,
		OnLeadershipChange: srv.Metrics.SetSchedulerLeader,
	})
	worker.SetBeforeTick(srv.ProcessDueSchedules)
	worker.SetObserver(tracer, srv.Metrics)
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Run(ctx)
	}()
	return done
}

func startOSVMirror(ctx context.Context, cfg *config.Config, st *store.Store, logger *zap.Logger) (<-chan struct{}, error) {
	done := make(chan struct{})
	if len(cfg.OSVMirrorEcosystems) == 0 {
		close(done)
		return done, nil
	}
	if !cfg.OSVMirrorSyncAllowed() {
		logger.Info("offline mode disabled automatic OSV mirror downloads; only a file:// mirror URL is allowed",
			zap.Strings("ecosystems", cfg.OSVMirrorEcosystems),
			zap.String("source", osvmirror.Describe(cfg.OSVMirrorURL)))
		close(done)
		return done, nil
	}
	mirror, err := osvmirror.New(osvmirror.Config{
		BaseURL:     cfg.OSVMirrorURL,
		Ecosystems:  cfg.OSVMirrorEcosystems,
		Interval:    cfg.OSVMirrorInterval,
		FullRefresh: cfg.OSVMirrorFullRefresh,
	}, st, logger.Named("osv-mirror"))
	if err != nil {
		return nil, err
	}
	logger.Info("local OSV mirror enabled",
		zap.Strings("ecosystems", cfg.OSVMirrorEcosystems),
		zap.String("source", osvmirror.Describe(cfg.OSVMirrorURL)),
		zap.Duration("interval", cfg.OSVMirrorInterval))
	go func() {
		defer close(done)
		mirror.Run(ctx)
	}()
	return done, nil
}

func waitFor(component string, done <-chan struct{}, logger *zap.Logger) {
	select {
	case <-done:
	case <-time.After(workerShutdownTimeout):
		logger.Warn("timed out waiting for shutdown", zap.String("component", component), zap.Duration("timeout", workerShutdownTimeout))
	}
}
