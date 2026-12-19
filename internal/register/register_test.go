package register

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ca-service/internal/ca"
)

const sealsID, rootID = "sandbox/ca-seals", "sandbox/root"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// connect gives a pool whose search_path is a new schema, as the service's role
// has in production.
func connect(t *testing.T) *pgxpool.Pool {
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
		_, err := pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		if err != nil {
			t.Error(err)
		}
		pool.Close()
	})
	return pool
}

func newCA(name string, serial int64, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	c := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, parentKey = c, key
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, parentKey)))), key
}

// fixture is a register with a root and a seals CA, whose keys are here.
type fixture struct {
	*Register
	seals    *ca.Authority
	snapshot Snapshot
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	store, err := Open(t.Context(), connect(t))
	if err != nil {
		t.Fatal(err)
	}
	root, rootKey := newCA("Root", 1, nil, nil)
	issuing, key := newCA("Seals", 2, root, rootKey)
	f := fixture{Register: store, seals: must(ca.New(issuing, key, "https://pki.test/seals", ca.ProfileSeal))}
	rootCRL := must(must(ca.New(root, rootKey, "https://pki.test/root")).CRL(big.NewInt(7), nil))
	f.snapshot = Snapshot{
		Authorities: []Authority{
			{ID: rootID, Root: true, Certificate: root, CRL: rootCRL},
			{ID: sealsID, Certificate: issuing, CRL: must(f.seals.CRL(big.NewInt(10), nil))},
		},
		Entries: []Entry{
			{Authority: rootID, Profile: ProfileRoot, ApprovedBy: "pki.sh", Certificate: root},
			{Authority: rootID, Profile: ProfileIssuingCA, ApprovedBy: "pki.sh", Certificate: issuing},
			f.issue("fikua-sign:imported"),
		},
	}
	return f
}

func (f fixture) issue(holder string) Entry {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	csr := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key))
	hash := sha256.Sum256(csr)
	return Entry{
		Authority: sealsID, Profile: ca.ProfileSeal, Holder: holder, ApprovedBy: "admin", CSRSHA256: hash[:],
		Certificate: must(f.seals.IssueSeal(csr, holder, "", ca.Legal{
			Country: "ES", Entity: ca.Entity{Name: "Entitat (TEST)", ID: "VATES-B00000000"}, Name: "Segell (TEST)",
		})),
	}
}

func (f fixture) load(t *testing.T) {
	t.Helper()
	result, err := f.Import(t.Context(), f.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if result != (ImportResult{Added: 3}) {
		t.Fatalf("result: %+v", result)
	}
}

func wantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("error %v, want %v", err, want)
	}
}

func serialOf(e Entry) string { return Serial(e.Certificate.SerialNumber) }

func TestOpenAgainKeepsTheRegister(t *testing.T) {
	f := newFixture(t)
	f.load(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := Open(t.Context(), f.pool); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if list, err := f.Entries(t.Context()); err != nil || len(list) != 3 {
		t.Errorf("%d entries, %v", len(list), err)
	}
}

func TestRecordRevokeAndCRL(t *testing.T) {
	f := newFixture(t)
	f.load(t)
	ctx := t.Context()
	issued := f.issue("external:system")
	if err := f.Record(ctx, issued); err != nil {
		t.Fatal(err)
	}
	if err := f.Record(ctx, issued); err == nil {
		t.Error("the same certificate was recorded twice")
	}
	if err := f.Revoke(ctx, sealsID, serialOf(issued), "keyCompromise", "admin"); err != nil {
		t.Fatal(err)
	}
	wantError(t, f.Revoke(ctx, sealsID, serialOf(issued), "superseded", "other"), ErrRevoked)

	got, err := f.Entry(ctx, sealsID, serialOf(issued))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Certificate.Equal(issued.Certificate) || got.Holder != issued.Holder || got.ApprovedBy != "admin" ||
		string(got.CSRSHA256) != string(issued.CSRSHA256) || got.Profile != ca.ProfileSeal ||
		got.Revocation == nil || got.Revocation.Reason != "keyCompromise" || got.Revocation.By != "admin" {
		t.Errorf("entry: %+v", got)
	}

	for number := int64(11); number <= 12; number++ {
		crl, err := f.IssueCRL(ctx, sealsID, f.seals.CRL)
		if err != nil {
			t.Fatal(err)
		}
		if crl.Number.Int64() != number || len(crl.RevokedCertificateEntries) != 1 ||
			crl.RevokedCertificateEntries[0].SerialNumber.Cmp(issued.Certificate.SerialNumber) != 0 ||
			!crl.RevokedCertificateEntries[0].RevocationTime.Equal(got.Revocation.At) {
			t.Errorf("CRL %v: %+v", crl.Number, crl.RevokedCertificateEntries)
		}
		authorities, err := f.Authorities(ctx)
		if err != nil || len(authorities) != 2 || string(authorities[0].CRL.Raw) != string(crl.Raw) {
			t.Errorf("the CRL was not kept: %v", err)
		}
	}
}

func TestCRLNumbers(t *testing.T) {
	f := newFixture(t)
	f.load(t)
	failure := errors.New("no token")
	_, err := f.IssueCRL(t.Context(), sealsID, func(*big.Int, []ca.Revoked) (*x509.RevocationList, error) { return nil, failure })
	wantError(t, err, failure)
	if _, err := f.IssueCRL(t.Context(), sealsID, func(*big.Int, []ca.Revoked) (*x509.RevocationList, error) {
		return f.seals.CRL(big.NewInt(99), nil)
	}); err == nil {
		t.Error("a CRL with another number was kept")
	}
	if _, err := f.IssueCRL(t.Context(), sealsID, func(number *big.Int, _ []ca.Revoked) (*x509.RevocationList, error) {
		other, key := newCA("Other", 2, nil, nil)
		return must(ca.New(other, key, "https://pki.test/other")).CRL(number, nil)
	}); err == nil {
		t.Error("a CRL of another CA was kept")
	}

	// At the same time: each one gets its own number, from 11.
	var mutex sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			crl, err := f.IssueCRL(t.Context(), sealsID, f.seals.CRL)
			if err != nil {
				t.Error(err)
				return
			}
			mutex.Lock()
			defer mutex.Unlock()
			seen[crl.Number.Int64()] = true
		})
	}
	wg.Wait()
	for n := int64(11); n <= 15; n++ {
		if !seen[n] {
			t.Errorf("no CRL has the number %d: %v", n, seen)
		}
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	f.load(t)
	ctx := t.Context()
	wantError(t, f.Revoke(ctx, rootID, "02", "superseded", "admin"), ErrOffline)
	wantError(t, f.Revoke(ctx, "sandbox/ca-none", "02", "superseded", "admin"), ErrNotFound)
	wantError(t, f.Revoke(ctx, sealsID, "02", "superseded", "admin"), ErrNotFound)
	wantError(t, f.Revoke(ctx, sealsID, "02", "certificateHold", "admin"), ca.ErrInvalid)
	if f.Revoke(ctx, sealsID, serialOf(f.snapshot.Entries[2]), "superseded", "") == nil {
		t.Error("a revocation without who approved it")
	}
	_, err := f.IssueCRL(ctx, rootID, f.seals.CRL)
	wantError(t, err, ErrOffline)
	_, err = f.Entry(ctx, sealsID, "02")
	wantError(t, err, ErrNotFound)

	for name, change := range map[string]func(*Entry){
		"no holder":   func(e *Entry) { e.Holder = "" },
		"no approver": func(e *Entry) { e.ApprovedBy = "" },
		"no CSR hash": func(e *Entry) { e.CSRSHA256 = nil },
		"of a root":   func(e *Entry) { e.Authority = rootID },
		"of no CA":    func(e *Entry) { e.Authority = "" },
		"another CA":  func(e *Entry) { e.Certificate, _ = newCA("Other", 3, nil, nil) },
	} {
		e := f.issue("external:system")
		change(&e)
		if f.Record(ctx, e) == nil {
			t.Errorf("recorded with %s", name)
		}
	}
}

func TestImportAgain(t *testing.T) {
	f := newFixture(t)
	f.load(t)
	if result, err := f.Import(t.Context(), f.snapshot); err != nil || result != (ImportResult{}) {
		t.Fatalf("the same snapshot: %+v, %v", result, err)
	}
	// pki.sh went on: one more certificate, one revocation and a new CRL.
	at := time.Now().UTC().Truncate(time.Second)
	entry := &f.snapshot.Entries[2]
	entry.Revocation = &Revocation{At: at, Reason: "superseded", By: "pki.sh"}
	f.snapshot.Entries = append(f.snapshot.Entries, f.issue("external:new"))
	f.snapshot.Authorities[1].CRL = must(f.seals.CRL(big.NewInt(11), []ca.Revoked{
		{Serial: entry.Certificate.SerialNumber, At: at, Reason: "superseded"},
	}))
	if result, err := f.Import(t.Context(), f.snapshot); err != nil || result != (ImportResult{Added: 1, Revoked: 1}) {
		t.Fatalf("the next snapshot: %+v, %v", result, err)
	}
	got, err := f.Entry(t.Context(), sealsID, serialOf(*entry))
	if err != nil || got.Revocation == nil || *got.Revocation != *entry.Revocation {
		t.Errorf("revocation: %+v, %v", got.Revocation, err)
	}
	if crl, err := f.IssueCRL(t.Context(), sealsID, f.seals.CRL); err != nil || crl.Number.Int64() != 12 {
		t.Errorf("next CRL: %v", err)
	}
}

// Once the service works, the folder is not the register: nothing is imported.
func TestImportRefusesAFolderThatIsBehind(t *testing.T) {
	for name, use := range map[string]func(context.Context, fixture) error{
		"issued": func(ctx context.Context, f fixture) error { return f.Record(ctx, f.issue("external:system")) },
		"revoked": func(ctx context.Context, f fixture) error {
			return f.Revoke(ctx, sealsID, serialOf(f.snapshot.Entries[2]), "superseded", "admin")
		},
		"CRL": func(ctx context.Context, f fixture) error {
			_, err := f.IssueCRL(ctx, sealsID, f.seals.CRL)
			return err
		},
		"another CRL with the same number": func(_ context.Context, f fixture) error {
			f.snapshot.Authorities[1].CRL = must(f.seals.CRL(big.NewInt(10), []ca.Revoked{{
				Serial: big.NewInt(5), At: time.Now(), Reason: "superseded",
			}}))
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.load(t)
			if err := use(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			f.snapshot.Entries = append(f.snapshot.Entries, f.issue("external:late"))
			_, err := f.Import(t.Context(), f.snapshot)
			wantError(t, err, ErrBehind)
			_, err = f.Entry(t.Context(), sealsID, serialOf(f.snapshot.Entries[3]))
			wantError(t, err, ErrNotFound)
		})
	}
	t.Run("a CA is missing", func(t *testing.T) {
		f := newFixture(t)
		f.load(t)
		f.snapshot.Authorities = f.snapshot.Authorities[:1]
		_, err := f.Import(t.Context(), f.snapshot)
		wantError(t, err, ErrBehind)
	})
}

func TestStatus(t *testing.T) {
	now := time.Now()
	e := Entry{Certificate: &x509.Certificate{NotAfter: now}}
	if e.Status(now) != Valid || e.Status(now.Add(time.Second)) != Expired {
		t.Error("valid until its last second")
	}
	e.Revocation = &Revocation{}
	if e.Status(now.Add(time.Second)) != Revoked {
		t.Error("revoked stays revoked")
	}
}

func TestName(t *testing.T) {
	der, err := asn1.Marshal(pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: []int{2, 5, 4, 6}, Value: "ES"}, {Type: []int{2, 5, 4, 97}, Value: "VATES-B00000000"},
		{Type: []int{2, 5, 4, 42}, Value: "Núria"}, {Type: []int{1, 2, 3}, Value: "x"},
		{Type: []int{2, 5, 4, 3}, Value: "#Un, dos "},
	}}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	got, err := Name(der)
	want := `CN=\#Un\, dos\ ,1.2.3=x,GN=Núria,organizationIdentifier=VATES-B00000000,C=ES`
	if err != nil || got != want {
		t.Errorf("%s, %v", got, err)
	}
	if _, err := Name([]byte("x")); err == nil {
		t.Error("a wrong name was read")
	}
}
