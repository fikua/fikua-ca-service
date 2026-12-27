package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ca-service/internal/token"
	"github.com/fikua/fikua-ca-service/internal/token/softhsm"
)

var library string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "softhsm")
	if err == nil {
		library, err = softhsm.Setup(dir, "rehearsal")
	}
	if err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// The rehearsal of ADR 0024 (migration, step 2): a throwaway CA whose key is
// imported in a token issues, revokes and publishes its CRL, and OpenSSL, which
// is not our code, accepts the first certificate and refuses it once revoked.
func TestRehearsalWithATokenCheckedByOpenSSL(t *testing.T) {
	softhsm.Require(t, library)
	module, err := token.Load(library)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Close() })
	tk, err := module.Open("rehearsal", softhsm.PIN)
	if err != nil {
		t.Fatal(err)
	}
	root, issuing, key := hierarchy(t)
	signer, err := tk.Import("ca-seals", key)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := New(issuing, signer, "http://pki.example/ca-seals", ProfileSeal, ProfileWallet)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := authority.IssueSeal(newCSR(t), "external:x-dev", "dev", legal())
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "Sandbox X DEV (TEST)" {
		t.Errorf("common name %q", leaf.Subject.CommonName)
	}

	clean, err := authority.CRL(big.NewInt(1), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !clean.ThisUpdate.After(leaf.NotBefore) {
		t.Error("the CRL must be later than the certificate")
	}
	if out, err := opensslVerify(t, root, issuing, leaf, clean); err != nil {
		t.Errorf("refused: %s", out)
	}

	revoked, err := authority.CRL(big.NewInt(2), []Revoked{{leaf.SerialNumber, time.Now(), "superseded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := revoked.CheckSignatureFrom(issuing); err != nil {
		t.Error(err)
	}
	if out, err := opensslVerify(t, root, issuing, leaf, revoked); err == nil || !strings.Contains(out, "certificate revoked") {
		t.Errorf("want it revoked: %s", out)
	}
}

func opensslVerify(t *testing.T, root, issuing, leaf *x509.Certificate, crl *x509.RevocationList) (string, error) {
	t.Helper()
	openssl := ""
	for _, path := range []string{"/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/bin/openssl"} {
		if _, err := os.Stat(path); err == nil {
			openssl = path
			break
		}
	}
	if openssl == "" {
		t.Skip("needs OpenSSL 3")
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	out, err := exec.Command(openssl, "verify", "-x509_strict", "-crl_check",
		"-CAfile", write("root.pem", "CERTIFICATE", root.Raw),
		"-untrusted", write("ca.pem", "CERTIFICATE", issuing.Raw),
		"-CRLfile", write("ca.crl", "X509 CRL", crl.Raw),
		write("leaf.pem", "CERTIFICATE", leaf.Raw)).CombinedOutput()
	return string(out), err
}

// hierarchy is a throwaway root and an issuing CA, with the CA's key.
func hierarchy(t *testing.T) (root, issuing *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	rootKey, key := newKey(t), newKey(t)
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	sign := func(template, parent *x509.Certificate, public any, signer crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	rootTemplate := template(1, "Throwaway Root (TEST)")
	root = sign(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	return root, sign(template(2, "Throwaway CA (TEST)"), root, key.Public(), rootKey), key
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func csrOf(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	// What the CSR asks for must not reach the certificate.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Not this name"}, DNSNames: []string{"not-this-host.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newCSR(t *testing.T) []byte { t.Helper(); return csrOf(t, newKey(t)) }

func legal() Legal {
	return Legal{Country: "ES", Entity: Entity{Name: "Sandbox X (TEST)", ID: "NTRES-SANDBOXX"}, Name: "Sandbox X"}
}

func newAuthority(t *testing.T, profiles ...Profile) (*Authority, *ecdsa.PrivateKey) {
	t.Helper()
	_, issuing, key := hierarchy(t)
	authority, err := New(issuing, key, "http://pki.example/ca", profiles...)
	if err != nil {
		t.Fatal(err)
	}
	return authority, key
}

func TestTheCSROnlyGivesTheKey(t *testing.T) {
	authority, _ := newAuthority(t, ProfileSeal)
	leaf, err := authority.IssueSeal(newCSR(t), "external:x-dev", "dev", legal())
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 0 || strings.Contains(leaf.Subject.String(), "Not this name") {
		t.Errorf("the CSR's data is in the certificate: %s %v", leaf.Subject, leaf.DNSNames)
	}
	if leaf.IsCA || leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("CA %t, %s", leaf.IsCA, leaf.SignatureAlgorithm)
	}
}

func TestRefusedRequests(t *testing.T) {
	all, caKey := newAuthority(t, ProfilePerson, ProfilePersonCorporate, ProfileSeal, ProfileWallet, ProfileAccess)
	seals, _ := newAuthority(t, ProfileSeal)
	csr := newCSR(t)
	tampered := append([]byte(nil), csr...)
	tampered[len(tampered)-1] ^= 1
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	seal := func(csr []byte, holder string, env Environment, change func(*Legal)) error {
		l := legal()
		if change != nil {
			change(&l)
		}
		_, err := all.IssueSeal(csr, holder, env, l)
		return err
	}
	person := func(p Person) error { _, err := all.IssuePerson(csr, p); return err }
	access := func(c Contact) error {
		_, err := all.IssueAccess(csr, "external:rp", legal(), c, nil)
		return err
	}
	tests := map[string]error{
		"no CSR":                    seal(nil, "external:x-dev", "dev", nil),
		"CSR changed":               seal(tampered, "external:x-dev", "dev", nil),
		"P-384 key":                 seal(csrOf(t, p384), "external:x-dev", "dev", nil),
		"RSA key":                   seal(csrOf(t, rsaKey), "external:x-dev", "dev", nil),
		"the CA's own key":          seal(csrOf(t, caKey), "external:x-dev", "dev", nil),
		"holder without a kind":     seal(csr, "x-dev", "dev", nil),
		"holder of another env":     seal(csr, "external:x-pro", "dev", nil),
		"holder of two envs":        seal(csr, "external:x-dev-pro", "dev", nil),
		"provider is not pro":       seal(csr, "external:x-provider", "pro", nil),
		"unknown environment":       seal(csr, "external:x-test", "test", nil),
		"environment in the name":   seal(csr, "external:x-dev", "dev", func(l *Legal) { l.Name = "Sandbox X DEV" }),
		"entity identifier":         seal(csr, "external:x-dev", "dev", func(l *Legal) { l.Entity.ID = "B00000000" }),
		"name too long":             seal(csr, "external:x-dev", "dev", func(l *Legal) { l.Entity.Name = strings.Repeat("x", 65) }),
		"line break in a name":      seal(csr, "external:x-dev", "dev", func(l *Legal) { l.Entity.Name = "a\nb" }),
		"wrong DNI letter":          person(Person{Given: "A", Surname: "B", NationalID: "99999999A"}),
		"DNI and passport":          person(Person{Given: "A", Surname: "B", NationalID: "99999999R", Passport: "AB12345", PassportFrom: "ES"}),
		"no document":               person(Person{Given: "A", Surname: "B"}),
		"passport without country":  person(Person{Given: "A", Surname: "B", Passport: "AB12345"}),
		"access without contact":    access(Contact{Host: "rp.example.com"}),
		"access with a bad host":    access(Contact{Host: "rp.example.com,DNS:evil", Emails: []string{"a@example.com"}}),
		"access with http contact":  access(Contact{Host: "rp.example.com", URIs: []string{"http://rp.example.com"}}),
		"access with an http entry": access(Contact{Host: "rp.example.com", Emails: []string{"a@example.com"}, Service: "http://registrar.example/wrp/A/services/b"}),
		"access with a named email": access(Contact{Host: "rp.example.com", Emails: []string{"A <a@example.com>"}}),
	}
	_, tests["profile of another CA"] = seals.IssuePerson(csr, Person{Given: "A", Surname: "B", NationalID: "99999999R"})
	_, tests["unknown revocation reason"] = all.CRL(big.NewInt(1), []Revoked{{big.NewInt(5), time.Now(), "certificateHold"}})
	for name, err := range tests {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	if err := person(Person{Given: "A", Surname: "B", NationalID: "X0000000T"}); err != nil {
		t.Errorf("a valid NIE: %v", err)
	}
}

func TestNewRefusesAKeyThatIsNotTheCertificates(t *testing.T) {
	_, issuing, _ := hierarchy(t)
	if _, err := New(issuing, newKey(t), ""); err == nil {
		t.Error("accepted another key")
	}
	leafKey := newKey(t)
	authority, _ := newAuthority(t, ProfileWallet)
	leaf, err := authority.IssueWallet(csrOf(t, leafKey), "external:w", "", legal())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(leaf, leafKey, ""); err == nil {
		t.Error("accepted a leaf as a CA")
	}
}

func TestNoLeafOutlivesItsCA(t *testing.T) {
	authority, _ := newAuthority(t, ProfileWallet)
	authority.now = func() time.Time { return authority.certificate.NotAfter.Add(-24 * time.Hour) }
	if _, err := authority.IssueWallet(newCSR(t), "external:w", "", legal()); err == nil {
		t.Error("issued beyond the CA's expiry")
	}
}
