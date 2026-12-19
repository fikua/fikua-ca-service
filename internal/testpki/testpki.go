// Package testpki gives the tests throwaway CAs and a PostgreSQL schema.
package testpki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Must is v, or a panic: a test cannot go on without it.
func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// CA is a test CA with its key.
type CA struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
}

// NewCA makes a CA signed by parent; nil, self-signed.
func NewCA(name string, serial int64, parent *CA) *CA {
	key := Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent = &CA{Certificate: template, Key: key}
	}
	der := Must(x509.CreateCertificate(rand.Reader, template, parent.Certificate, &key.PublicKey, parent.Key))
	return &CA{Certificate: Must(x509.ParseCertificate(der)), Key: key}
}

// CSR is a DER certificate request of a new key.
func CSR() []byte {
	key := Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	return Must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key))
}

// Connect gives a pool whose search_path is a new schema, as the service's role
// has in production. Without TEST_DATABASE_URL the test is skipped; in CI it fails.
func Connect(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL is not set")
		}
		t.Skip("TEST_DATABASE_URL is not set")
	}
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	schema := "t_" + strings.ToLower(rand.Text())
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		pool.Close()
	})
	return pool
}
