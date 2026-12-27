package service

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

type fixture struct {
	*Service
	store *register.Register
	seals *testpki.CA
}

func keysOf(issuing map[string]*testpki.CA) KeySource {
	return func(token, key string) (crypto.Signer, error) {
		c, ok := issuing[token+"/"+key]
		if !ok {
			return nil, errors.New("no such key")
		}
		return c.Key, nil
	}
}

func newFixture(t *testing.T, ids ...string) (fixture, error) {
	t.Helper()
	store, err := register.Open(t.Context(), testpki.Connect(t))
	if err != nil {
		t.Fatal(err)
	}
	crl := func(c *testpki.CA) *x509.RevocationList {
		return testpki.Must(testpki.Must(ca.New(c.Certificate, c.Key, "")).CRL(big.NewInt(10), nil))
	}
	root := testpki.NewCA("Root", 1, nil)
	s := register.Snapshot{Authorities: []register.Authority{
		{ID: "sandbox-qtsp/root", Root: true, Certificate: root.Certificate, CRL: crl(root)},
	}}
	issuing := map[string]*testpki.CA{}
	for i, id := range ids {
		c := testpki.NewCA(id, int64(i+2), root)
		issuing[id] = c
		s.Authorities = append(s.Authorities, register.Authority{ID: id, Certificate: c.Certificate, CRL: crl(c)})
	}
	if _, err := store.Import(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	service, err := New(t.Context(), store, keysOf(issuing), "http://pki.test", t.TempDir(), ca.TestDocuments{}, Options{}, slog.New(slog.DiscardHandler))
	return fixture{Service: service, store: store, seals: issuing[sealsCA]}, err
}

func (f fixture) published(t *testing.T) *x509.RevocationList {
	t.Helper()
	der, err := os.ReadFile(filepath.Join(f.crlDir, sealsCA+".crl"))
	if err != nil {
		t.Fatal(err)
	}
	crl := testpki.Must(x509.ParseRevocationList(der))
	if err := crl.CheckSignatureFrom(f.seals.Certificate); err != nil {
		t.Fatal(err)
	}
	return crl
}

func (f fixture) refresh(t *testing.T) int64 {
	t.Helper()
	if err := f.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f.published(t).Number.Int64()
}

func seal() Request {
	return Request{Profile: ca.ProfileSeal, Holder: "external:system", CSR: testpki.CSR(), Legal: &ca.Legal{
		Country: "ES", Entity: ca.Entity{Name: "Entitat (TEST)", ID: "VATES-B00000000"}, Name: "Segell (TEST)",
	}}
}

func TestRefresh(t *testing.T) {
	f, err := newFixture(t, sealsCA)
	if err != nil {
		t.Fatal(err)
	}
	if n := f.refresh(t); n != 10 {
		t.Errorf("a fresh CRL was not only published: number %d", n)
	}
	file := filepath.Join(f.crlDir, sealsCA+".crl")
	if err := os.WriteFile(file, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := f.refresh(t); n != 10 {
		t.Errorf("a broken file: number %d", n)
	}

	day := time.Now().Add(crlEvery)
	f.now = func() time.Time { return day }
	if n := f.refresh(t); n != 11 {
		t.Errorf("after 24 hours: number %d", n)
	}
}

// A revocation whose CRL could not be published is in the next one.
func TestRevocationWithoutItsCRL(t *testing.T) {
	f, err := newFixture(t, sealsCA)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := f.Issue(t.Context(), "admin", seal())
	if err != nil {
		t.Fatal(err)
	}
	crlDir := f.crlDir
	f.crlDir = filepath.Join(crlDir, "file", "below")
	if err := os.WriteFile(filepath.Join(crlDir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, published, err := f.Revoke(t.Context(), "admin", entry.ID(), "superseded"); err != nil || published {
		t.Errorf("published %v, error %v", published, err)
	}
	if f.Refresh(t.Context()) == nil {
		t.Error("a CRL that cannot be published is not an error")
	}
	f.crlDir = crlDir
	if n := f.refresh(t); n != 11 || len(f.published(t).RevokedCertificateEntries) != 1 {
		t.Errorf("number %d, entries %v", n, f.published(t).RevokedCertificateEntries)
	}

	// Revoked, but the service stopped before it signed the CRL.
	second := testpki.Must(f.Issue(t.Context(), "admin", seal()))
	if _, err := f.store.Revoke(t.Context(), second.ID(), "superseded", "admin"); err != nil {
		t.Fatal(err)
	}
	if n := f.refresh(t); n != 12 || len(f.published(t).RevokedCertificateEntries) != 2 {
		t.Errorf("number %d, entries %v", n, f.published(t).RevokedCertificateEntries)
	}
}

func TestHealth(t *testing.T) {
	f, err := newFixture(t, sealsCA)
	if err != nil {
		t.Fatal(err)
	}
	if fresh, err := f.Health(t.Context()); err != nil || !fresh {
		t.Errorf("fresh %v, error %v", fresh, err)
	}
	later := time.Now().Add(crlLate + time.Minute)
	f.now = func() time.Time { return later }
	if fresh, err := f.Health(t.Context()); err != nil || fresh {
		t.Errorf("a CRL without renewals: fresh %v, error %v", fresh, err)
	}
}

func TestNewRefuses(t *testing.T) {
	if _, err := newFixture(t); err == nil {
		t.Error("a register without issuing CAs")
	}
	if _, err := newFixture(t, "sandbox-qtsp/ca-other"); err == nil {
		t.Error("a CA whose profiles are not known")
	}
	f, err := newFixture(t, sealsCA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(t.Context(), f.store, keysOf(nil), "http://pki.test", t.TempDir(), ca.TestDocuments{}, Options{}, slog.Default()); err == nil {
		t.Error("a CA without its key")
	}
	other := map[string]*testpki.CA{sealsCA: testpki.NewCA("Other", 5, nil)}
	if _, err := New(t.Context(), f.store, keysOf(other), "http://pki.test", t.TempDir(), ca.TestDocuments{}, Options{}, slog.Default()); err == nil {
		t.Error("a CA with another key")
	}
}

// A refused document may be a real one: not even the default logger has it.
func TestRefusedDocumentIsNotLogged(t *testing.T) {
	f, err := newFixture(t, personsCA)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	_, err = f.Issue(t.Context(), "admin", Request{
		Profile: ca.ProfilePerson, CSR: testpki.CSR(), Person: &ca.Person{Given: "A", Surname: "B", NationalID: "12345678Z"},
	})
	if !errors.Is(err, ca.ErrInvalid) || strings.Contains(err.Error()+logs.String(), "12345678") {
		t.Errorf("error %v, logs %q", err, logs.String())
	}
}
