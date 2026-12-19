// Command fikua-ca is the CA service of Fikua Trust. For now it only imports the
// register of pki.sh.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ca-service/internal/pkifolder"
	"github.com/fikua/fikua-ca-service/internal/register"
)

const usage = `usage:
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
	if len(args) != 2 || (args[0] != "check-register" && args[0] != "import-register") {
		return errors.New(usage)
	}
	snapshot, err := pkifolder.Read(args[1])
	if err != nil {
		return err
	}
	fmt.Printf("%d CAs and %d certificates: the files agree\n", len(snapshot.Authorities), len(snapshot.Entries))
	if args[0] == "check-register" {
		return nil
	}

	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	store, err := register.Open(ctx, pool)
	if err != nil {
		return err
	}
	result, err := store.Import(ctx, snapshot)
	if err != nil {
		return err
	}
	fmt.Printf("imported: %d certificates added, %d revoked\n", result.Added, result.Revoked)
	return nil
}
