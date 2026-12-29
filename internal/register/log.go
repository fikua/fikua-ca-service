package register

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/fikua/fikua-ca-service/internal/ctlog"
)

// Log adds an entry at the end of the transparency log. Until it returns, the
// certificate must not be signed.
func (r *Register) Log(ctx context.Context, e ctlog.Entry) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE log_entries IN EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock the log: %w", err)
		}
		_, err := tx.Exec(ctx, `INSERT INTO log_entries (position, logged_at, issuer_key_hash, tbs)
			SELECT count(*), $1, $2, $3 FROM log_entries`, e.Timestamp, e.IssuerKeyHash[:], e.TBS)
		if err != nil {
			return fmt.Errorf("add to the log: %w", err)
		}
		return nil
	})
}

// LogEntries are those of the transparency log, in order.
func (r *Register) LogEntries(ctx context.Context) ([]ctlog.Entry, error) {
	rows, err := r.pool.Query(ctx, `SELECT logged_at, issuer_key_hash, tbs FROM log_entries ORDER BY position`)
	if err != nil {
		return nil, fmt.Errorf("read the log: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ctlog.Entry, error) {
		var e ctlog.Entry
		var hash []byte
		err := row.Scan(&e.Timestamp, &hash, &e.TBS)
		copy(e.IssuerKeyHash[:], hash)
		return e, err
	})
}
