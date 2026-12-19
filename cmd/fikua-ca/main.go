// Command fikua-ca is the CA service of Fikua Trust.
package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ca-service/internal/api"
	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/config"
	"github.com/fikua/fikua-ca-service/internal/pkifolder"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/service"
	"github.com/fikua/fikua-ca-service/internal/telemetry"
	"github.com/fikua/fikua-ca-service/internal/token"
)

const usage = `usage:
  fikua-ca serve                          the API and the CRLs (README, configuration)
  fikua-ca check-register <pki folder>    read and cross-check the folder; no database
  fikua-ca import-register <pki folder>   the same, and import it (DATABASE_URL)`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "serve":
		return serve(ctx)
	case len(args) == 2 && args[0] == "check-register":
		_, err := readFolder(args[1])
		return err
	case len(args) == 2 && args[0] == "import-register":
		return importRegister(ctx, args[1])
	default:
		return errors.New(usage)
	}
}

func readFolder(dir string) (register.Snapshot, error) {
	snapshot, err := pkifolder.Read(dir)
	if err != nil {
		return snapshot, err
	}
	fmt.Printf("%d CAs and %d certificates: the files agree\n", len(snapshot.Authorities), len(snapshot.Entries))
	return snapshot, nil
}

func importRegister(ctx context.Context, dir string) error {
	snapshot, err := readFolder(dir)
	if err != nil {
		return err
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL is not set")
	}
	pool, store, err := openRegister(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	result, err := store.Import(ctx, snapshot)
	if err != nil {
		return err
	}
	fmt.Printf("imported: %d certificates added, %d revoked\n", result.Added, result.Revoked)
	return nil
}

func openRegister(ctx context.Context, url string) (*pgxpool.Pool, *register.Register, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		// Its text may have the URL, with the password.
		return nil, nil, errors.New("DATABASE_URL is not valid")
	}
	config.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableAcquireTracer())
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, nil, err
	}
	store, err := register.Open(ctx, pool)
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	return pool, store, nil
}

func serve(ctx context.Context) (err error) {
	shutdown, err := telemetry.Setup(ctx, "fikua-ca-service")
	if err != nil {
		return err
	}
	log := slog.Default()
	defer func() {
		// Logged before the flush, so it also reaches the Collector.
		if err != nil {
			log.Error("service stopped", "error.type", "start_failed", "error.message", err.Error())
		}
		flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(flush)
	}()
	cfg, err := config.FromEnv(service.Providers)
	if err != nil {
		return err
	}
	pool, store, err := openRegister(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	module, err := token.Load(cfg.PKCS11Library)
	if err != nil {
		return err
	}
	defer func() { _ = module.Close() }()
	tokens := make(map[string]*token.Token, len(cfg.PINs))
	for label, pin := range cfg.PINs {
		if tokens[label], err = module.Open(label, pin); err != nil {
			return err
		}
	}
	keys := func(label, key string) (crypto.Signer, error) {
		t, ok := tokens[label]
		if !ok {
			return nil, fmt.Errorf("there is no token %q", label)
		}
		return t.Key(key)
	}
	authority, err := service.New(ctx, store, keys, cfg.PublicURL, cfg.CRLDir, log)
	if err != nil {
		return err
	}

	verifier := auth.NewVerifier(ctx, telemetry.HTTPClient(10*time.Second), cfg.Issuer, cfg.JWKSURL, cfg.Audience, cfg.Group)
	server := &http.Server{
		Addr:              cfg.Listen,
		Handler:           telemetry.HTTPHandler(api.New(authority, store, verifier, log)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// If the server fails, the CRLs stop too, before the token closes.
	ctx, cancel := context.WithCancel(ctx)
	var work sync.WaitGroup
	defer work.Wait()
	defer cancel()
	work.Go(func() { authority.Run(ctx) })
	work.Go(func() {
		<-ctx.Done()
		grace, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		_ = server.Shutdown(grace)
	})
	log.Info("service listening", "addr", cfg.Listen)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
