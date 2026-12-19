package register

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrBehind: the register has something that the snapshot does not, so the
// snapshot is not the register any more.
var ErrBehind = errors.New("the folder is behind the register")

// Snapshot is the register of pki.sh, read from its folder.
type Snapshot struct {
	Authorities []Authority
	Entries     []Entry
}

// ImportResult counts what an import changed.
type ImportResult struct{ Added, Revoked int }

// Import brings the register up to the snapshot, all or nothing. It can run
// again while pki.sh still issues. Once this service issues, revokes or signs a
// CRL, the snapshot is behind and the import is refused.
func (r *Register) Import(ctx context.Context, s Snapshot) (ImportResult, error) {
	var result ImportResult
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE authorities, certificates IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		if err := importAuthorities(ctx, tx, s.Authorities); err != nil {
			return err
		}
		var err error
		result, err = importEntries(ctx, tx, s.Entries)
		return err
	})
	if err != nil {
		return ImportResult{}, fmt.Errorf("import the register: %w", err)
	}
	return result, nil
}

func importAuthorities(ctx context.Context, tx pgx.Tx, authorities []Authority) error {
	ids := make([]string, 0, len(authorities))
	for _, a := range authorities {
		if !a.CRL.Number.IsInt64() {
			return fmt.Errorf("%s: the CRL number is too big", a.ID)
		}
		// The same number must be the same CRL: OpenSSL and this service would
		// otherwise have signed two.
		tag, err := tx.Exec(ctx, `INSERT INTO authorities AS a (id, root, certificate, crl_number, crl)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (id) DO UPDATE SET crl_number = EXCLUDED.crl_number, crl = EXCLUDED.crl
			WHERE a.root = EXCLUDED.root AND a.certificate = EXCLUDED.certificate
			  AND (a.crl_number < EXCLUDED.crl_number OR a.crl = EXCLUDED.crl)`,
			a.ID, a.Root, a.Certificate.Raw, a.CRL.Number.Int64(), a.CRL.Raw)
		if err != nil {
			return fmt.Errorf("%s: %w", a.ID, err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%s has another certificate or a later CRL: %w", a.ID, ErrBehind)
		}
		ids = append(ids, a.ID)
	}
	var missing int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM authorities WHERE NOT id = ANY($1)`, ids).Scan(&missing); err != nil {
		return err
	}
	if missing > 0 {
		return fmt.Errorf("%d CAs are only in the register: %w", missing, ErrBehind)
	}
	return nil
}

func importEntries(ctx context.Context, tx pgx.Tx, entries []Entry) (ImportResult, error) {
	var result ImportResult
	rows, err := tx.Query(ctx, `SELECT sha256, revoked_at FROM certificates`)
	if err != nil {
		return result, err
	}
	known := map[[sha256.Size]byte]*time.Time{}
	var sum []byte
	var revokedAt *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&sum, &revokedAt}, func() error {
		known[[sha256.Size]byte(sum)] = revokedAt
		revokedAt = nil
		return nil
	}); err != nil {
		return result, err
	}
	for _, e := range entries {
		sum := sha256.Sum256(e.Certificate.Raw)
		serial := Serial(e.Certificate.SerialNumber)
		before, exists := known[sum]
		delete(known, sum)
		switch {
		case !exists:
			if err := insert(ctx, tx, e); err != nil {
				return result, err
			}
			result.Added++
		case before != nil && (e.Revocation == nil || !before.Equal(e.Revocation.At)):
			return result, fmt.Errorf("certificate %s was revoked in the register: %w", serial, ErrBehind)
		case before == nil && e.Revocation != nil:
			if _, err := tx.Exec(ctx, `UPDATE certificates SET revoked_at = $2, revocation_reason = $3, revoked_by = $4
				WHERE sha256 = $1`, sum[:], e.Revocation.At, e.Revocation.Reason, e.Revocation.By); err != nil {
				return result, fmt.Errorf("revoke the certificate %s: %w", serial, err)
			}
			result.Revoked++
		}
	}
	if len(known) > 0 {
		return result, fmt.Errorf("%d certificates are only in the register: %w", len(known), ErrBehind)
	}
	return result, nil
}
