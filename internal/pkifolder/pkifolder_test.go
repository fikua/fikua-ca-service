package pkifolder

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
)

const indexTime = "060102150405Z"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func write(t *testing.T, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func toPEM(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func newCA(name string, serial int64, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)))), key
}

func indexLine(c *x509.Certificate, revocation string) string {
	status := "V"
	if revocation != "" {
		status = "R"
	}
	return strings.Join([]string{
		status, c.NotAfter.Format(indexTime), revocation, register.Serial(c.SerialNumber), "unknown", "/CN=x",
	}, "\t") + "\n"
}

// folder writes a PKI as pki.sh does: one provider, its root, a seals CA with a
// valid and a revoked certificate, and one registered list signer.
type folder struct {
	dir, seals     string
	valid, revoked string // serial numbers
}

func newFolder(t *testing.T) folder {
	t.Helper()
	dir := t.TempDir()
	root, rootKey := newCA("Root", 0x10, nil, nil)
	seals, sealsKey := newCA("Seals", 0x11, root, rootKey)
	rootAuthority := must(ca.New(root, rootKey, "https://pki.test/root"))
	authority := must(ca.New(seals, sealsKey, "https://pki.test/seals", ca.ProfileSeal))

	issue := func(holder string) *x509.Certificate {
		key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		csr := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key))
		return must(authority.IssueSeal(csr, holder, "", ca.Legal{
			Country: "ES", Entity: ca.Entity{Name: "Entitat, S.L. (TEST)", ID: "VATES-B00000000"}, Name: "Segell (TEST)",
		}))
	}
	valid, revoked := issue("fikua-sign:one"), issue("external:two")
	at := time.Now().UTC().Truncate(time.Second)

	f := folder{
		dir: dir, seals: filepath.Join(dir, "providers", "sandbox", "ca-seals"),
		valid: register.Serial(valid.SerialNumber), revoked: register.Serial(revoked.SerialNumber),
	}
	rootDir := filepath.Join(dir, "providers", "sandbox", "root")
	for path, c := range map[string]*x509.Certificate{
		rootDir + "/cert.pem": root, rootDir + "/certs/10.pem": root, rootDir + "/certs/11.pem": seals,
		f.seals + "/cert.pem": seals, f.seals + "/certs/" + f.valid + ".pem": valid,
		f.seals + "/certs/" + f.revoked + ".pem":    revoked,
		dir + "/registered/list-signers/signer.pem": root,
	} {
		write(t, path, toPEM("CERTIFICATE", c.Raw))
	}
	write(t, rootDir+"/index.txt", indexLine(root, "")+indexLine(seals, ""))
	write(t, rootDir+"/crlnumber", "1001\n")
	write(t, rootDir+"/crl.pem", toPEM("X509 CRL", must(rootAuthority.CRL(big.NewInt(0x1000), nil)).Raw))
	write(t, f.seals+"/index.txt", indexLine(valid, "")+indexLine(revoked, at.Format(indexTime)+",superseded"))
	write(t, f.seals+"/crlnumber", "1005\n")
	write(t, f.seals+"/crl.pem", toPEM("X509 CRL", must(authority.CRL(big.NewInt(0x1004), []ca.Revoked{
		{Serial: revoked.SerialNumber, At: at, Reason: "superseded"},
	})).Raw))
	tsv := "serial\tissued\tprofile\tkey\tsubject\n"
	for holder, c := range map[string]*x509.Certificate{"fikua-sign:one": valid, "external:two": revoked} {
		tsv += fmt.Sprintf("%s\t2026-01-01\tseal\t%s\t%s\n", register.Serial(c.SerialNumber), holder, must(register.Name(c.RawSubject)))
	}
	write(t, f.seals+"/issued.tsv", tsv)
	return f
}

func TestRead(t *testing.T) {
	f := newFolder(t)
	s, err := Read(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Authorities) != 2 || !s.Authorities[0].Root || s.Authorities[1].Root ||
		s.Authorities[1].ID != "sandbox/ca-seals" || s.Authorities[1].CRL.Number.Int64() != 0x1004 {
		t.Errorf("authorities: %+v", s.Authorities)
	}
	got := map[string]string{}
	for _, e := range s.Entries {
		line := fmt.Sprintf("%s %s %s", e.Authority, e.Profile, e.Holder)
		if e.Revocation != nil {
			line += " " + string(e.Revocation.Reason)
		}
		key := register.Serial(e.Certificate.SerialNumber)
		if e.Authority == "" {
			key = "registered"
		}
		got[key] = line
	}
	want := map[string]string{
		"10": "sandbox/root root ", "11": "sandbox/root issuing_ca ", "registered": " list_signer ",
		f.valid:   "sandbox/ca-seals seal fikua-sign:one",
		f.revoked: "sandbox/ca-seals seal external:two superseded",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("entries:\n got %v\nwant %v", got, want)
	}
}

// Every disagreement between the files stops the import.
func TestReadRefusesFilesThatDisagree(t *testing.T) {
	replace := func(file, before, after string) func(*testing.T, folder) {
		return func(t *testing.T, f folder) {
			path := filepath.Join(f.seals, file)
			text := string(must(os.ReadFile(path)))
			from, to := strings.ReplaceAll(before, "VALID", f.valid), strings.ReplaceAll(after, "VALID", f.valid)
			if !strings.Contains(text, from) {
				t.Fatalf("%s does not have %q", file, from)
			}
			write(t, path, strings.Replace(text, from, to, 1))
		}
	}
	copyFile := func(from, to string) func(*testing.T, folder) {
		return func(t *testing.T, f folder) {
			write(t, filepath.Join(f.seals, to), string(must(os.ReadFile(filepath.Join(f.seals, from)))))
		}
	}
	cases := map[string]struct {
		change func(*testing.T, folder)
		want   string
	}{
		"a certificate that is not in the index": {copyFile("cert.pem", "certs/FF.pem"), "certs/ has 3"},
		"a certificate of another CA": {func(t *testing.T, f folder) {
			copyFile("../root/certs/11.pem", "certs/"+f.valid+".pem")(t, f)
		}, "has the serial number 11"},
		"a certificate that is missing": {func(t *testing.T, f folder) {
			if err := os.Remove(filepath.Join(f.seals, "certs", f.valid+".pem")); err != nil {
				t.Fatal(err)
			}
		}, "no such file"},
		"revoked only in the CRL": {func(t *testing.T, f folder) {
			path := filepath.Join(f.seals, "index.txt")
			fields := strings.Split(strings.Split(string(must(os.ReadFile(path))), "\n")[1], "\t")
			replace("index.txt", "R\t"+fields[1]+"\t"+fields[2], "V\t"+fields[1]+"\t")(t, f)
		}, "index.txt has 0 revoked"},
		"another revocation time": {func(t *testing.T, f folder) {
			path := filepath.Join(f.seals, "index.txt")
			fields := strings.Split(strings.Split(string(must(os.ReadFile(path))), "\n")[1], "\t")
			replace("index.txt", fields[2], "260101000000Z,superseded")(t, f)
		}, "not in crl.pem at the same time"},
		"an unknown status":           {replace("index.txt", "V\t", "X\t"), `unknown status "X"`},
		"a valid one with revocation": {replace("index.txt", "\t\tVALID", "\t260101000000Z\tVALID"), "is not revoked"},
		"an unknown reason":           {replace("index.txt", ",superseded", ",certificateHold"), "unknown revocation reason"},
		"a line that is cut":          {replace("index.txt", "\tunknown", ""), "5 fields"},
		"a wrong CRL number":          {replace("crlnumber", "1005", "1006"), "the number before crlnumber"},
		"a CRL of another CA":         {copyFile("../root/crl.pem", "crl.pem"), "crl.pem"},
		"no CRL":                      {copyFile("cert.pem", "crl.pem"), "not a PEM X509 CRL"},
		"another subject":             {replace("issued.tsv", "CN=Segell", "CN=Altre"), "another subject"},
		"an unknown profile":          {replace("issued.tsv", "\tseal\t", "\tvisa\t"), `unknown profile "visa"`},
		"an unknown holder":           {replace("issued.tsv", "fikua-sign:one", "someone"), `unknown holder "someone"`},
		"a serial only in issued.tsv": {replace("issued.tsv", "VALID", "00"), "is not in issued.tsv"},
		"issued.tsv without a header": {replace("issued.tsv", "serial\t", "number\t"), "header"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFolder(t)
			c.change(t, f)
			_, err := Read(f.dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestReadNeedsAProvider(t *testing.T) {
	if _, err := Read(t.TempDir()); err == nil {
		t.Error("an empty folder was read")
	}
}

func TestReadNeedsTheCAInItsRoot(t *testing.T) {
	f := newFolder(t)
	root := filepath.Join(f.dir, "providers", "sandbox", "root")
	first, _, _ := strings.Cut(string(must(os.ReadFile(root+"/index.txt"))), "\n")
	write(t, root+"/index.txt", first+"\n")
	if err := os.Remove(root + "/certs/11.pem"); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(f.dir); err == nil || !strings.Contains(err.Error(), "not in the register of its root") {
		t.Errorf("error: %v", err)
	}
}

func TestParseTime(t *testing.T) {
	for text, want := range map[string]string{
		"461126091935Z": "2046-11-26T09:19:35Z", "20610101000000Z": "2061-01-01T00:00:00Z",
	} {
		if got, err := parseTime(text); err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("%s: %v %v", text, got, err)
		}
	}
	if _, err := parseTime("tomorrow"); err == nil {
		t.Error("a wrong time was read")
	}
}
