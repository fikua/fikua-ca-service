package register

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

const sealsID, rootID = "sandbox/ca-seals", "sandbox/root"

func must[T any](v T, err error) T { return testpki.Must(v, err) }

// fixture is a register with a root and a seals CA, whose keys are here.
type fixture struct {
	*Register
	seals    *ca.Authority
	snapshot Snapshot
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	store, err := Open(t.Context(), testpki.Connect(t))
	if err != nil {
		t.Fatal(err)
	}
	root := testpki.NewCA("Root", 1, nil)
	issuing := testpki.NewCA("Seals", 2, root)
	f := fixture{Register: store, seals: must(ca.New(issuing.Certificate, issuing.Key, "https://pki.test/seals", ca.ProfileSeal))}
	rootCRL := must(must(ca.New(root.Certificate, root.Key, "https://pki.test/root")).CRL(big.NewInt(7), nil))
	f.snapshot = Snapshot{
		Authorities: []Authority{
			{ID: rootID, Root: true, Certificate: root.Certificate, CRL: rootCRL},
			{ID: sealsID, Certificate: issuing.Certificate, CRL: must(f.seals.CRL(big.NewInt(10), nil))},
		},
		Entries: []Entry{
			{Authority: rootID, Profile: ProfileRoot, ApprovedBy: "pki.sh", Certificate: root.Certificate},
			{Authority: rootID, Profile: ProfileIssuingCA, ApprovedBy: "pki.sh", Certificate: issuing.Certificate},
			f.issue("fikua-sign:imported"),
		},
	}
	return f
}

func (f fixture) issue(holder string) Entry {
	csr := testpki.CSR()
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

// other imports a certificate that is only registered.
func (f fixture) other(t *testing.T) Entry {
	t.Helper()
	e := Entry{Profile: ProfileListSigner, ApprovedBy: "pki.sh", Certificate: testpki.NewCA("Signer", 9, nil).Certificate}
	f.snapshot.Entries = append(f.snapshot.Entries, e)
	if _, err := f.Import(t.Context(), f.snapshot); err != nil {
		t.Fatal(err)
	}
	return e
}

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
	revoked, err := f.Revoke(ctx, issued.ID(), "keyCompromise", "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Revoke(ctx, issued.ID(), "superseded", "other")
	wantError(t, err, ErrRevoked)
	if authorities, err := f.Authorities(ctx); err != nil || authorities[0].Revoked != 1 || authorities[1].Revoked != 0 {
		t.Errorf("revoked of each CA: %+v, %v", authorities, err)
	}

	got, err := f.Entry(ctx, issued.ID())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Certificate.Equal(issued.Certificate) || got.Holder != issued.Holder || got.ApprovedBy != "admin" ||
		string(got.CSRSHA256) != string(issued.CSRSHA256) || got.Profile != ca.ProfileSeal ||
		got.Revocation == nil || *got.Revocation != *revoked.Revocation || got.Revocation.Reason != "keyCompromise" || got.Revocation.By != "admin" {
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
		other := testpki.NewCA("Other", 2, nil)
		return must(ca.New(other.Certificate, other.Key, "https://pki.test/other")).CRL(number, nil)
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
	root, signer, leaf := f.snapshot.Entries[0], f.other(t), f.snapshot.Entries[2]
	for name, c := range map[string]struct {
		id     []byte
		reason ca.Reason
		want   error
	}{
		"of a root":         {root.ID(), "superseded", ErrOffline},
		"only registered":   {signer.ID(), "superseded", ErrOffline},
		"not there":         {[]byte("none"), "superseded", ErrNotFound},
		"an unknown reason": {leaf.ID(), "certificateHold", ca.ErrInvalid},
	} {
		if _, err := f.Revoke(ctx, c.id, c.reason, "admin"); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := f.Revoke(ctx, leaf.ID(), "superseded", ""); err == nil {
		t.Error("a revocation without who approved it")
	}
	_, err := f.IssueCRL(ctx, rootID, f.seals.CRL)
	wantError(t, err, ErrOffline)
	_, err = f.Entry(ctx, []byte("none"))
	wantError(t, err, ErrNotFound)

	for name, change := range map[string]func(*Entry){
		"no holder":   func(e *Entry) { e.Holder = "" },
		"no approver": func(e *Entry) { e.ApprovedBy = "" },
		"no CSR hash": func(e *Entry) { e.CSRSHA256 = nil },
		"of a root":   func(e *Entry) { e.Authority = rootID },
		"of no CA":    func(e *Entry) { e.Authority = "" },
		"another CA":  func(e *Entry) { e.Certificate = testpki.NewCA("Other", 3, nil).Certificate },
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
	got, err := f.Entry(t.Context(), entry.ID())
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
			_, err := f.Revoke(ctx, f.snapshot.Entries[2].ID(), "superseded", "admin")
			return err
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
			_, err = f.Entry(t.Context(), f.snapshot.Entries[3].ID())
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
