// Command fikua-ca is the CA service of Fikua Trust.
package main

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ca-service/internal/api"
	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/config"
	"github.com/fikua/fikua-ca-service/internal/ctlog"
	"github.com/fikua/fikua-ca-service/internal/pkifolder"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/registrar"
	"github.com/fikua/fikua-ca-service/internal/service"
	"github.com/fikua/fikua-ca-service/internal/telemetry"
	"github.com/fikua/fikua-ca-service/internal/token"
)

const usage = `usage:
  fikua-ca serve                          the API and the CRLs (README, configuration)
  fikua-ca healthcheck                    GET /health of the service in this container
  fikua-ca import-key <provider>/<CA>     put the CA's key (PEM, standard input) in its token
  fikua-ca create-log-key                 make the key of the transparency log in the token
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
	case len(args) == 1 && args[0] == "healthcheck":
		return healthcheck(ctx)
	case len(args) == 2 && args[0] == "import-key":
		return importKey(ctx, args[1])
	case len(args) == 1 && args[0] == "create-log-key":
		return createLogKey()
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
	pool, store, err := openRegister(ctx, os.Getenv("DATABASE_URL"))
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

func openRegister(ctx context.Context, dsn string) (*pgxpool.Pool, *register.Register, error) {
	if dsn == "" {
		return nil, nil, errors.New("DATABASE_URL is not set")
	}
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// Its text may have the URL, with the password.
		return nil, nil, errors.New("DATABASE_URL is not valid")
	}
	poolConfig.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableAcquireTracer())
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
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

func importKey(ctx context.Context, id string) error {
	provider, _, _ := strings.Cut(id, "/")
	library, pin, err := config.Token(provider)
	if err != nil {
		return err
	}
	pem, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return err
	}
	pool, store, err := openRegister(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	module, err := token.Load(library)
	if err != nil {
		return err
	}
	defer func() { _ = module.Close() }()
	hsm, err := module.Open(provider, pin)
	if err != nil {
		return err
	}
	if err := service.ImportKey(ctx, store, hsm, id, pem); err != nil {
		return err
	}
	fmt.Printf("%s: its key is in the token, and a test CRL signed with it verifies\n", id)
	return nil
}

// createLogKey makes the key of the log, once, and prints the public one: the
// wallets need it.
func createLogKey() (err error) {
	library, pin, err := config.Token(service.LogToken)
	if err != nil {
		return err
	}
	module, err := token.Load(library)
	if err != nil {
		return err
	}
	defer func() { _ = module.Close() }()
	hsm, err := module.Open(service.LogToken, pin)
	if err != nil {
		return err
	}
	key, err := hsm.Generate(service.LogKey)
	if err != nil {
		return err
	}
	log, err := ctlog.New(key)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(log.PublicKey()))
	return nil
}

// options of the access certificates, from the configuration.
func options(cfg config.Config, keys service.KeySource) (service.Options, error) {
	var o service.Options
	if cfg.Registrar != "" {
		o.Registrar = registrar.New(cfg.Registrar, telemetry.HTTPClient(10*time.Second))
	}
	if !cfg.TransparencyLog {
		return o, nil
	}
	key, err := keys(service.LogToken, service.LogKey)
	if err != nil {
		return o, fmt.Errorf("key of the transparency log: %w", err)
	}
	o.Log, err = ctlog.New(key)
	return o, err
}

// healthcheck is the image's HEALTHCHECK (DEP-10): 200 is healthy.
func healthcheck(ctx context.Context) error {
	_, port, err := net.SplitHostPort(config.Listen())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// It never leaves the container.
	address := url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", port), Path: "/health"}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %d", response.StatusCode)
	}
	return nil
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
	access, err := options(cfg, keys)
	if err != nil {
		return err
	}
	authority, err := service.New(ctx, store, keys, cfg.PublicURL, cfg.CRLDir, cfg.TestDocuments, access, log)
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
