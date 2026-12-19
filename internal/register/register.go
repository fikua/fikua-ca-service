// Package register keeps every certificate of the simulated providers, and the
// CRL numbers of their CAs, in PostgreSQL (fikua-docs ADR 0024, section 7).
// Nothing here deletes an entry.
package register

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ca-service/internal/ca"
)

var (
	// ErrNotFound: the register has no such certificate or CA.
	ErrNotFound = errors.New("not in the register")
	// ErrRevoked: the certificate was already revoked.
	ErrRevoked = errors.New("already revoked")
	// ErrOffline: the CA is a root, which only its operator uses, offline.
	ErrOffline = errors.New("the CA is operated offline")
)

// Profiles of the certificates that this service does not issue.
const (
	ProfileRoot       ca.Profile = "root"
	ProfileIssuingCA  ca.Profile = "issuing_ca"
	ProfileListSigner ca.Profile = "list_signer"
	ProfileLegacyCA   ca.Profile = "legacy_ca"
)

// Authority is a CA of one of the providers, with its last CRL.
type Authority struct {
	ID          string // <provider>/<folder>, e.g. sandbox-qtsp/ca-seals
	Root        bool
	Certificate *x509.Certificate
	CRL         *x509.RevocationList
	// Revoked certificates in the register; only Authorities sets it. More than
	// those of the CRL: a revocation is not published yet.
	Revoked int
}

// Entry is a certificate in the register.
type Entry struct {
	Authority   string // empty: not issued by this PKI
	Profile     ca.Profile
	Holder      string // who has the key, e.g. fikua-sign:<credential>; empty if not known
	ApprovedBy  string
	CSRSHA256   []byte // nil: not recorded
	Certificate *x509.Certificate
	Revocation  *Revocation
}

// Revocation of a certificate.
type Revocation struct {
	At     time.Time
	Reason ca.Reason
	By     string
}

// ID of the entry: the SHA-256 of its certificate.
func (e Entry) ID() []byte {
	sum := sha256.Sum256(e.Certificate.Raw)
	return sum[:]
}

// Status of an entry.
type Status string

// A revoked certificate stays revoked after it expires.
const (
	Valid   Status = "valid"
	Revoked Status = "revoked"
	Expired Status = "expired"
)

// Status of the entry at a given time.
func (e Entry) Status(at time.Time) Status {
	switch {
	case e.Revocation != nil:
		return Revoked
	case at.After(e.Certificate.NotAfter):
		return Expired
	default:
		return Valid
	}
}

// Register is the store. The database role's search_path names its schema.
type Register struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// Open applies the missing migrations.
func Open(ctx context.Context, pool *pgxpool.Pool) (*Register, error) {
	if err := migrate(ctx, pool); err != nil {
		return nil, fmt.Errorf("migrate the register: %w", err)
	}
	return &Register{pool: pool, now: time.Now}, nil
}

// Record adds a certificate that one of the issuing CAs has just issued. Until
// it returns, the certificate must not leave the service.
func (r *Register) Record(ctx context.Context, e Entry) error {
	if e.Holder == "" || len(e.CSRSHA256) != sha256.Size || e.Revocation != nil {
		return errors.New("an issued certificate needs its holder and its CSR's hash, and is not revoked")
	}
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		issuer, _, err := onlineAuthority(ctx, tx, e.Authority, false)
		if err != nil {
			return err
		}
		if err := e.Certificate.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("the certificate is not of %s: %w", e.Authority, err)
		}
		return insert(ctx, tx, e)
	})
}

// Revoke marks a certificate, by its SHA-256, as revoked now. Its CA's next CRL
// has it.
func (r *Register) Revoke(ctx context.Context, id []byte, reason ca.Reason, by string) (Entry, error) {
	if err := reason.Check(); err != nil {
		return Entry{}, err
	}
	if by == "" {
		return Entry{}, errors.New("a revocation needs who approved it")
	}
	var entry Entry
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		if entry, err = readEntry(ctx, tx, id, ` FOR UPDATE`); err != nil {
			return err
		}
		if entry.Authority == "" {
			return fmt.Errorf("a certificate that is only registered: %w", ErrOffline)
		}
		if _, _, err := onlineAuthority(ctx, tx, entry.Authority, false); err != nil {
			return err
		}
		if entry.Revocation != nil {
			return ErrRevoked
		}
		entry.Revocation = &Revocation{At: r.now().UTC().Truncate(time.Second), Reason: reason, By: by}
		_, err = tx.Exec(ctx, `UPDATE certificates SET revoked_at = $2, revocation_reason = $3, revoked_by = $4
			WHERE sha256 = $1`, id, entry.Revocation.At, reason, by)
		if err != nil {
			return fmt.Errorf("revoke the certificate: %w", err)
		}
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// IssueCRL gives sign the CA's next CRL number and its revoked certificates, and
// keeps the CRL that it returns. If it fails, the number is not used.
func (r *Register) IssueCRL(ctx context.Context, authority string,
	sign func(number *big.Int, revoked []ca.Revoked) (*x509.RevocationList, error),
) (*x509.RevocationList, error) {
	var crl *x509.RevocationList
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// The row's lock makes two CRLs of one CA wait for each other.
		issuer, last, err := onlineAuthority(ctx, tx, authority, true)
		if err != nil {
			return err
		}
		revoked, err := revokedOf(ctx, tx, authority)
		if err != nil {
			return err
		}
		number := big.NewInt(last + 1)
		crl, err = sign(number, revoked)
		if err != nil {
			return err
		}
		if crl.Number == nil || crl.Number.Cmp(number) != 0 {
			return fmt.Errorf("the CRL of %s does not have the number %s", authority, number)
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("the CRL is not of %s: %w", authority, err)
		}
		_, err = tx.Exec(ctx, `UPDATE authorities SET crl_number = $2, crl = $3 WHERE id = $1`, authority, last+1, crl.Raw)
		if err != nil {
			return fmt.Errorf("keep the CRL: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return crl, nil
}

func revokedOf(ctx context.Context, tx pgx.Tx, authority string) ([]ca.Revoked, error) {
	rows, err := tx.Query(ctx, `SELECT serial, revoked_at, revocation_reason FROM certificates
		WHERE authority = $1 AND revoked_at IS NOT NULL ORDER BY serial`, authority)
	if err != nil {
		return nil, fmt.Errorf("read the revoked certificates: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ca.Revoked, error) {
		var serial string
		var entry ca.Revoked
		if err := row.Scan(&serial, &entry.At, &entry.Reason); err != nil {
			return entry, err
		}
		var ok bool
		if entry.Serial, ok = new(big.Int).SetString(serial, 16); !ok {
			return entry, fmt.Errorf("serial number %q", serial)
		}
		return entry, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the revoked certificates: %w", err)
	}
	return list, nil
}

// onlineAuthority is the certificate and the last CRL number of an issuing CA.
func onlineAuthority(ctx context.Context, tx pgx.Tx, id string, lock bool) (*x509.Certificate, int64, error) {
	query := `SELECT root, certificate, crl_number FROM authorities WHERE id = $1`
	if lock {
		query += ` FOR UPDATE`
	}
	var root bool
	var der []byte
	var number int64
	err := tx.QueryRow(ctx, query, id).Scan(&root, &der, &number)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, fmt.Errorf("CA %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("read the CA %s: %w", id, err)
	}
	if root {
		return nil, 0, fmt.Errorf("%s: %w", id, ErrOffline)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, 0, fmt.Errorf("certificate of the CA %s: %w", id, err)
	}
	return certificate, number, nil
}

// Authorities of both providers, by identifier.
func (r *Register) Authorities(ctx context.Context) ([]Authority, error) {
	rows, err := r.pool.Query(ctx, `SELECT id, root, certificate, crl,
		(SELECT count(*) FROM certificates WHERE authority = id AND revoked_at IS NOT NULL) FROM authorities ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read the CAs: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Authority, error) {
		var a Authority
		var certificate, crl []byte
		if err := row.Scan(&a.ID, &a.Root, &certificate, &crl, &a.Revoked); err != nil {
			return a, err
		}
		var err error
		if a.Certificate, err = x509.ParseCertificate(certificate); err != nil {
			return a, err
		}
		a.CRL, err = x509.ParseRevocationList(crl)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the CAs: %w", err)
	}
	return list, nil
}

const entryColumns = `COALESCE(authority, ''), profile, holder, approved_by, csr_sha256, certificate,
	revoked_at, COALESCE(revocation_reason, ''), COALESCE(revoked_by, '')`

// Entries are all the certificates, the newest first.
func (r *Register) Entries(ctx context.Context) ([]Entry, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+entryColumns+` FROM certificates ORDER BY not_before DESC, sha256`)
	if err != nil {
		return nil, fmt.Errorf("read the register: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanEntry)
	if err != nil {
		return nil, fmt.Errorf("read the register: %w", err)
	}
	return list, nil
}

// Entry is one certificate, by its SHA-256.
func (r *Register) Entry(ctx context.Context, id []byte) (Entry, error) {
	return readEntry(ctx, r.pool, id, "")
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func readEntry(ctx context.Context, db querier, id []byte, lock string) (Entry, error) {
	rows, err := db.Query(ctx, `SELECT `+entryColumns+` FROM certificates WHERE sha256 = $1`+lock, id)
	if err != nil {
		return Entry{}, fmt.Errorf("read the register: %w", err)
	}
	entry, err := pgx.CollectExactlyOneRow(rows, scanEntry)
	if errors.Is(err, pgx.ErrNoRows) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, fmt.Errorf("read the register: %w", err)
	}
	return entry, nil
}

func scanEntry(row pgx.CollectableRow) (Entry, error) {
	var e Entry
	var der []byte
	var at *time.Time
	var revocation Revocation
	err := row.Scan(&e.Authority, &e.Profile, &e.Holder, &e.ApprovedBy, &e.CSRSHA256, &der,
		&at, &revocation.Reason, &revocation.By)
	if err != nil {
		return e, err
	}
	if at != nil {
		revocation.At = at.UTC()
		e.Revocation = &revocation
	}
	e.Certificate, err = x509.ParseCertificate(der)
	return e, err
}

func insert(ctx context.Context, tx pgx.Tx, e Entry) error {
	c := e.Certificate
	issuer, err := Name(c.RawIssuer)
	if err != nil {
		return err
	}
	subject, err := Name(c.RawSubject)
	if err != nil {
		return err
	}
	var at *time.Time
	var reason, by *string
	if v := e.Revocation; v != nil {
		text := string(v.Reason)
		at, reason, by = &v.At, &text, &v.By
	}
	_, err = tx.Exec(ctx, `INSERT INTO certificates (sha256, authority, serial, issuer, subject, not_before, not_after,
		profile, holder, approved_by, csr_sha256, certificate, revoked_at, revocation_reason, revoked_by)
		VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		e.ID(), e.Authority, Serial(c.SerialNumber), issuer, subject, c.NotBefore, c.NotAfter,
		e.Profile, e.Holder, e.ApprovedBy, e.CSRSHA256, c.Raw, at, reason, by)
	if err != nil {
		return fmt.Errorf("record the certificate %s: %w", Serial(c.SerialNumber), err)
	}
	return nil
}
