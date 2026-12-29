package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/ctlog"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/registrar"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

const (
	ohveaCA = accessCA + "ohvea"
	devCA   = accessCA + "dev"
)

type accessFixture struct {
	fixture
	key     *ecdsa.PrivateKey
	address string
	status  *string // of the service in the register; "" does not answer
}

func newAccessFixture(t *testing.T) accessFixture {
	t.Helper()
	f, err := newFixture(t, ohveaCA, devCA)
	if err != nil {
		t.Fatal(err)
	}
	status := registrar.Active
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case status == "":
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path != "/wrp/VATES-A/services/portal":
			w.WriteHeader(http.StatusNotFound)
		default:
			payload := fmt.Sprintf(`{"data":{"legalPerson":{"legalName":["Org (TEST)"]},"identifier":[{"identifier":"VATES-A"}],
				"services":[{"serviceTradeName":"Portal (TEST)","status":%q}]}}`, status)
			_, _ = w.Write([]byte("e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"))
		}
	}))
	t.Cleanup(server.Close)
	key := testpki.Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	f.options = Options{Registrar: registrar.New(server.URL, server.Client()), Log: testpki.Must(ctlog.New(key))}
	return accessFixture{fixture: f, key: key, address: server.URL + "/wrp/VATES-A/services/portal", status: &status}
}

func (f accessFixture) request(env ca.Environment, address string) Request {
	return Request{
		Profile: ca.ProfileAccess, Environment: env, Holder: "external:rp", CSR: testpki.CSR(),
		Legal:   &ca.Legal{Country: "ES", Entity: ca.Entity{Name: "Org (TEST)", ID: "VATES-A"}, Name: "Portal (TEST)"},
		Contact: &ca.Contact{Host: "rp.example.com", Emails: []string{"a@example.com"}, Service: address},
	}
}

func TestAccessNamesTheRegisteredService(t *testing.T) {
	f := newAccessFixture(t)
	entry := testpki.Must(f.Issue(t.Context(), "admin", f.request("ohvea", f.address)))
	if uris := entry.Certificate.URIs; len(uris) != 1 || uris[0].String() != f.address {
		t.Errorf("URIs %v", uris)
	}
	for name, change := range map[string]func(*Request){
		"another entity":  func(r *Request) { r.Legal.Entity.ID = "VATES-B" },
		"another name":    func(r *Request) { r.Legal.Entity.Name = "Other (TEST)" },
		"another service": func(r *Request) { r.Legal.Name = "Other (TEST)" },
		"not registered":  func(r *Request) { r.Contact.Service = strings.Replace(f.address, "portal", "none", 1) },
		"other register":  func(r *Request) { r.Contact.Service = "https://other.example/wrp/VATES-A/services/portal" },
	} {
		r := f.request("ohvea", f.address)
		change(&r)
		if _, err := f.Issue(t.Context(), "admin", r); !errors.Is(err, ca.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	*f.status = registrar.Suspended
	if _, err := f.Issue(t.Context(), "admin", f.request("ohvea", f.address)); !errors.Is(err, ca.ErrInvalid) {
		t.Errorf("suspended: %v", err)
	}
	*f.status = ""
	if _, err := f.Issue(t.Context(), "admin", f.request("ohvea", f.address)); err == nil || errors.Is(err, ca.ErrInvalid) {
		t.Errorf("the register does not answer: %v", err)
	}
	f.options.Registrar = nil
	if _, err := f.Issue(t.Context(), "admin", f.request("ohvea", f.address)); !errors.Is(err, ca.ErrInvalid) {
		t.Errorf("without a register: %v", err)
	}
}

func TestFollowRegister(t *testing.T) {
	for _, end := range []string{registrar.Suspended, registrar.Revoked} {
		t.Run(end, func(t *testing.T) {
			f := newAccessFixture(t)
			named := testpki.Must(f.Issue(t.Context(), "admin", f.request("ohvea", f.address)))
			plain := testpki.Must(f.Issue(t.Context(), "admin", f.request("ohvea", "")))
			state := func(e register.Entry) register.Status {
				return testpki.Must(f.store.Entry(t.Context(), e.ID())).Status(f.now())
			}
			for _, status := range []string{registrar.Active, "", "unknown"} {
				*f.status = status
				f.followRegister(t.Context())
				if state(named) != register.Valid {
					t.Fatalf("revoked with the service %q", status)
				}
			}
			*f.status = end
			f.followRegister(t.Context())
			if state(named) != register.Revoked || state(plain) != register.Valid {
				t.Errorf("named %v, plain %v", state(named), state(plain))
			}
		})
	}
}

func TestTransparencyLog(t *testing.T) {
	f := newAccessFixture(t)
	if dev := testpki.Must(f.Issue(t.Context(), "admin", f.request("dev", ""))); hasProof(dev) {
		t.Error("a certificate of another environment has a proof")
	}
	entry := testpki.Must(f.Issue(t.Context(), "admin", f.request("ohvea", f.address)))
	if !hasProof(entry) {
		t.Fatal("no proof")
	}
	if err := f.publishLog(t.Context()); err != nil {
		t.Fatal(err)
	}
	var log publishedLog
	if err := json.Unmarshal(testpki.Must(os.ReadFile(filepath.Join(f.crlDir, LogFile))), &log); err != nil {
		t.Fatal(err)
	}
	if log.TreeSize != 1 || len(log.Entries) != 1 || log.Entries[0].Certificate != hex.EncodeToString(entry.ID()) {
		t.Fatalf("log %+v", log)
	}

	// The TBS in the log is the one of the certificate, but for the proof, the last extension.
	proof := entry.Certificate.Extensions[len(entry.Certificate.Extensions)-1]
	if !proof.Id.Equal(ctlog.OID) || !strings.Contains(string(entry.Certificate.RawTBSCertificate), string(entry.Certificate.RawSubjectPublicKeyInfo)) {
		t.Fatal("the proof is not the last extension")
	}
	// Extension: OCTET STRING, list, SCT. The SCT: version, log, time, extensions, algorithm, signature.
	sct := proof.Value[2+2+2:]
	if len(proof.Value) > 129 {
		sct = proof.Value[3+2+2:]
	}
	issuer := sha256.Sum256(f.authorities[ohveaCA].Certificate().RawSubjectPublicKeyInfo)
	tbs := log.Entries[0].TBS
	signed := slices.Concat([]byte{0, 0}, sct[33:41], []byte{0, 1}, issuer[:], binary.BigEndian.AppendUint32(nil, uint32(len(tbs)))[1:], tbs, []byte{0, 0})
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(&f.key.PublicKey, digest[:], sct[47:]) {
		t.Error("the signature of the log is not valid")
	}

	// For the test of the wallet, which reads the same proof with its own code.
	if dir := os.Getenv("SCT_SAMPLE_DIR"); dir != "" {
		out := map[string]string{
			"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: entry.Certificate.Raw})),
			"issuer":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.authorities[ohveaCA].Certificate().Raw})),
			"log_key":     base64.StdEncoding.EncodeToString(f.options.Log.PublicKey()),
		}
		if err := os.WriteFile(filepath.Join(dir, "sct-sample.json"), testpki.Must(json.Marshal(out)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func hasProof(e register.Entry) bool {
	_, has := loggedSerial(e.Certificate)
	return has
}
