package api

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel/log/global"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/service"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

// Acceptance tests of fikua-platform-iac#341: no document of a real person
// enters by the fields of an entity. Every document here is invented.

const (
	entitySealsCA  = "sandbox-qtsp/ca-seals"
	entityAccessCA = "sandbox-access/ca-access-dev"
)

// entityProfiles are the profiles that name an entity.
var entityProfiles = []string{"person_corporate", "seal", "wallet", "access"}

// textFields are the free texts of each profile, by their name in values.
var textFields = map[string][]string{
	"person":           {"given_name", "surname"},
	"person_corporate": {"given_name", "surname", "entity"},
	"seal":             {"entity", "unit", "common_name"},
	"wallet":           {"entity", "unit", "common_name"},
	"access":           {"entity", "unit", "common_name"},
}

type values map[string]string

// entityRequest is a right one of the profile, with these values changed.
func entityRequest(profile string, change values) object {
	v := values{
		"given_name": "Núria", "surname": "Prova", "entity": "Entitat", "id": "VATES-B00000000",
		"unit": "Unitat", "common_name": "Servei", "holder": "external:sistema",
	}
	for name, value := range change {
		v[name] = value
	}
	entity := object{"name": v["entity"], "id": v["id"]}
	body := object{"profile": profile, "csr": csr()}
	if strings.HasPrefix(profile, "person") {
		person := object{"given_name": v["given_name"], "surname": v["surname"], "national_id": "99999999R"}
		if profile == "person_corporate" {
			person["entity"] = entity
		}
		body["person"] = person
		return body
	}
	body["holder"] = v["holder"]
	body["legal"] = object{"country": "ES", "entity": entity, "unit": v["unit"], "common_name": v["common_name"]}
	if profile == "access" {
		body["environment"] = "dev"
		body["contact"] = object{"host": "verifier.test", "uris": []string{"https://verifier.test/help"}}
	}
	return body
}

func (f documentsFixture) send(t *testing.T, profile string, change values) (int, object, []byte) {
	t.Helper()
	return f.call(t, f.token(nil), "POST", "/admin/v1/certificates", entityRequest(profile, change))
}

var separators = regexp.MustCompile(`[^0-9A-Z]`)

// repeats says if the text has the number, written in any way.
func repeats(text, number string) bool {
	return strings.Contains(separators.ReplaceAllString(strings.ToUpper(text), ""), number)
}

// adds checks that the requests add this number of certificates to the register.
// It reads the register only twice: it is the slow part.
func (f documentsFixture) adds(t *testing.T, want int, requests func()) {
	t.Helper()
	before := len(f.registered(t))
	requests()
	if got := len(f.registered(t)) - before; got != want {
		t.Errorf("%d new certificates in the register, not %d", got, want)
	}
}

// issued checks that the certificate is issued and has the values.
func (f documentsFixture) issued(t *testing.T, profile string, change values) {
	t.Helper()
	status, got, raw := f.send(t, profile, change)
	if status != http.StatusCreated {
		t.Errorf("%s, %v: %d %s", profile, change, status, raw)
		return
	}
	subject := parse(t, got["pem"]).Subject.Names
	for field, value := range change {
		if field == "holder" {
			if got["holder"] != value {
				t.Errorf("%s, %v: holder %v", profile, change, got["holder"])
			}
		} else if !slices.ContainsFunc(subject, func(a pkix.AttributeTypeAndValue) bool { return a.Value == value }) {
			t.Errorf("%s, %v: the certificate has %v", profile, change, subject)
		}
	}
}

// refused checks that nothing is issued or audited, and that neither the answer
// nor the logs repeat the number.
func (f documentsFixture) refused(t *testing.T, profile string, change values, number string) {
	t.Helper()
	f.events.take()
	status, got, raw := f.send(t, profile, change)
	if text, _ := got["error_description"].(string); status != http.StatusBadRequest || got["error"] != "invalid_request" || text == "" {
		t.Errorf("%s, %v: not refused: %d %v", profile, change, status, got["error"])
	}
	if repeats(string(raw), number) {
		t.Errorf("%s, %v: the answer repeats the number", profile, change)
	}
	if repeats(f.logs.String(), number) {
		t.Errorf("%s, %v: the logs repeat the number", profile, change)
	}
	if list := f.events.take(); len(list) != 0 {
		t.Errorf("%s, %v: %d audit events of what was not issued", profile, change, len(list))
	}
}

// Example 1: entities without a person's document are certified as before.
func TestEntityExample1NormalEntitiesAreIssued(t *testing.T) {
	f := newDocumentsFixture(t, ca.TestDocuments{})
	f.adds(t, 8*4+4*14+3*3, func() {
		for _, id := range []string{
			"NTRES-SANDBOXPID", "VATES-B12345674", "NTRES-OIDFCONFORMANCE", "VATES-B00000000",
			"VATES-A12345674", "VATES-Q1234567D", "VATES-N1234567D", "NTRES-1234567890123",
		} {
			for _, profile := range entityProfiles {
				f.issued(t, profile, values{"id": id})
			}
		}
		for _, text := range []string{
			"Entitat B12345674", "Projecte 1234567890123",
			"Lot 123456789D",         // nine digits: its end looks like a DNI
			"Segell 2026-12-29 Test", // a date, and the letter of 20261229 is T
		} {
			for profile, fields := range textFields {
				for _, field := range fields {
					f.issued(t, profile, values{field: text})
				}
			}
		}
		for _, holder := range []string{"fikua-sign:entitat-001", "external:lot-123456789d", "external:sistema-20261229-test"} {
			for _, profile := range []string{"seal", "wallet", "access"} {
				f.issued(t, profile, values{"holder": holder})
			}
		}
	})
}

// Examples 2 and 3: a person's DNI, NIE or NIF (K, L, M) as the identifier of an
// entity, sent straight to the CA, is refused and nobody repeats it.
func TestEntityExample3IdentifierWithAPersonsDocumentIsRefused(t *testing.T) {
	f := newDocumentsFixture(t, ca.TestDocuments{})
	f.adds(t, 0, func() {
		for id, number := range map[string]string{
			"VATES-12345678Z": "12345678", // on nobody's list here
			"VATES-87654321X": "87654321",
			"VATES-87654321x": "87654321",
			"NTRES-87654321X": "87654321",
			"NTRES-X1234567L": "1234567",
			"VATES-Y1234567X": "1234567",
			"VATES-Z1234567R": "1234567",
			"VATES-K1234567L": "1234567",
			"VATES-L1234567L": "1234567",
			"VATES-M1234567L": "1234567",
			"NTRES-m1234567l": "1234567",
		} {
			for _, profile := range entityProfiles {
				f.refused(t, profile, values{"id": id}, number)
			}
		}
	})
}

// Example 4: a DNI or a NIE in a text is refused, however it is written.
func TestEntityExample4TextWithAPersonsDocumentIsRefused(t *testing.T) {
	f := newDocumentsFixture(t, documents(t, configured))
	f.adds(t, 0, func() {
		for text, number := range map[string]string{
			"87654321X":               "87654321",
			"Prova 87654321X":         "87654321",
			"Prova (87654321X) Test":  "87654321",
			"Prova 87654321x":         "87654321",
			"Prova 87.654.321-X":      "87654321",
			"Prova 87.654.321-x Test": "87654321",
			"Prova 87654321-X":        "87654321",
			"Prova 87654321 X":        "87654321",
			"Prova 87 654 321 X":      "87654321",
			"X1234567L":               "1234567",
			"Prova x-1.234.567-l":     "1234567",
			"Prova Y-1234567-X":       "1234567",
			"Prova Z 1234567 R":       "1234567",
		} {
			for profile, fields := range textFields {
				for _, field := range fields {
					f.refused(t, profile, values{field: text}, number)
				}
			}
		}
		for holder, number := range map[string]string{
			"external:87654321X":         "87654321",
			"external:nuria-87654321x":   "87654321",
			"external:nuria_87654321X":   "87654321",
			"external:87.654.321-x":      "87654321",
			"fikua-sign:x-87654321x-001": "87654321",
			"external:X1234567L":         "1234567",
			"external:x-1.234.567-l":     "1234567",
		} {
			for _, profile := range []string{"seal", "wallet", "access"} {
				f.refused(t, profile, values{"holder": holder}, number)
			}
		}
	})
}

// Example 5: a test sole trader, with a document that is always allowed or is on
// the list, is certified.
func TestEntityExample5AllowedDocumentsAreIssued(t *testing.T) {
	f := newDocumentsFixture(t, documents(t, configured))
	f.adds(t, 5*4, func() {
		for _, id := range []string{"VATES-99999999R", "VATES-00000000T", "VATES-X0000000T", "NTRES-99999999R", "VATES-12345678Z"} {
			for _, profile := range entityProfiles {
				f.issued(t, profile, values{"id": id})
			}
		}
	})
}

// earlier has certificates of before the rule, that it would not let issue now.
type earlier struct {
	documentsFixture
	entries []register.Entry
}

func newEarlierFixture(t *testing.T) earlier {
	t.Helper()
	f := earlier{documentsFixture: documentsFixture{fixture: newFixture(t), logs: &lines{}}}
	add := func(authority string, profile ca.Profile, holder, id, commonName string) {
		issuing := f.cas[authority]
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + len(f.entries))), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
			Subject: pkix.Name{Country: []string{"ES"}, CommonName: commonName, ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: id},
			}},
		}
		der := testpki.Must(x509.CreateCertificate(rand.Reader, template, issuing.Certificate, &issuing.Key.PublicKey, issuing.Key))
		f.entries = append(f.entries, register.Entry{
			Authority: authority, Profile: profile, Holder: holder, ApprovedBy: "pki.sh", Certificate: testpki.Must(x509.ParseCertificate(der)),
		})
	}
	add(entitySealsCA, ca.ProfileSeal, "external:antic", "VATES-"+unlisted, "Segell")
	add(entitySealsCA, ca.ProfileWallet, "external:antic", "VATES-B00000000", "Cartera "+unlisted)
	add(entityAccessCA, ca.ProfileAccess, "external:antic-"+unlisted, "VATES-B00000000", "Verificador")
	add(personsCA, ca.ProfilePersonCorporate, "", "VATES-K1234567L", "Antiga Persona")

	store := testpki.Must(register.Open(t.Context(), testpki.Connect(t)))
	var s register.Snapshot
	for id, c := range f.cas {
		crl := testpki.Must(testpki.Must(ca.New(c.Certificate, c.Key, "")).CRL(big.NewInt(10), nil))
		s.Authorities = append(s.Authorities, register.Authority{ID: id, Root: strings.HasSuffix(id, "/root"), Certificate: c.Certificate, CRL: crl})
		s.Entries = append(s.Entries, register.Entry{
			Authority: strings.Split(id, "/")[0] + "/root", Profile: register.ProfileIssuingCA, ApprovedBy: "pki.sh", Certificate: c.Certificate,
		})
	}
	s.Entries = append(s.Entries, f.entries...)
	if _, err := store.Import(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	keys := func(token, key string) (crypto.Signer, error) { return f.cas[token+"/"+key].Key, nil }
	authority, err := service.New(t.Context(), store, keys, "http://pki.test", f.crlDir, ca.TestDocuments{}, log)
	if err != nil {
		t.Fatal(err)
	}
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k", Algorithm: "ES256"}}})
	}))
	t.Cleanup(realm.Close)
	f.handler = New(authority, store, auth.NewVerifier(t.Context(), realm.Client(), issuer, realm.URL, audience, "pki-operators"), log)
	return f
}

func certificatePath(e register.Entry) string {
	return "/admin/v1/certificates/" + hex.EncodeToString(e.ID())
}

// seen checks that the list and its own page show the certificate as it was issued.
func (f earlier) seen(t *testing.T, e register.Entry, want register.Status) {
	t.Helper()
	id := hex.EncodeToString(e.ID())
	list := f.registered(t)
	i := slices.IndexFunc(list, func(v certificateView) bool { return v.ID == id })
	if i < 0 || list[i].Status != want || list[i].Holder != e.Holder || !strings.Contains(list[i].Subject, e.Certificate.Subject.CommonName) {
		t.Errorf("%s: the list does not show it as %s: %+v", e.Certificate.Subject, want, list)
	}
	status, got, raw := f.call(t, f.token(nil), "GET", certificatePath(e), nil)
	if status != http.StatusOK || got["status"] != string(want) || !parse(t, got["pem"]).Equal(e.Certificate) {
		t.Errorf("%s: its page does not show it as %s: %d %s", e.Certificate.Subject, want, status, raw)
	}
}

// revoke revokes it, and checks that a CRL signed now has it.
func (f earlier) revoke(t *testing.T, e register.Entry) {
	t.Helper()
	status, got, raw := f.call(t, f.token(nil), "POST", certificatePath(e)+"/revocation", object{"reason": "superseded"})
	if status != http.StatusOK || got["status"] != "revoked" || got["crl_published"] != true {
		t.Errorf("%s: revocation: %d %s", e.Certificate.Subject, status, raw)
		return
	}
	crl := testpki.Must(x509.ParseRevocationList(testpki.Must(os.ReadFile(filepath.Join(f.crlDir, e.Authority+".crl")))))
	if err := crl.CheckSignatureFrom(f.cas[e.Authority].Certificate); err != nil {
		t.Errorf("%s: the CRL: %v", e.Authority, err)
	}
	if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(r x509.RevocationListEntry) bool {
		return r.SerialNumber.Cmp(e.Certificate.SerialNumber) == 0
	}) {
		t.Errorf("%s: the published CRL does not have it", e.Certificate.Subject)
	}
}

// Example 6, and must never happen: the rule stops neither the page nor the
// revocation of an earlier certificate, nor the signature of its CRL.
func TestEntityExample6EarlierCertificatesAreSeenAndRevoked(t *testing.T) {
	f := newEarlierFixture(t)
	for _, e := range f.entries {
		f.seen(t, e, "valid")
		f.revoke(t, e)
		f.seen(t, e, "revoked")
	}
}

// Must never happen: a refused number in a log or in the audit archive. The
// revocation of an earlier certificate does not write its number either.
func TestEntityNeverARefusedNumberInALog(t *testing.T) {
	f := newEarlierFixture(t)
	audited := &trail{}
	before := global.GetLoggerProvider()
	global.SetLoggerProvider(sdklog.NewLoggerProvider(sdklog.WithProcessor(audited)))
	t.Cleanup(func() { global.SetLoggerProvider(before) })

	for profile, change := range map[string]values{
		"person":           {"surname": "Prova 87.654.321-X"},
		"person_corporate": {"id": "VATES-" + unlisted},
		"seal":             {"common_name": "Segell " + unlisted},
		"wallet":           {"unit": strings.ToLower(unlisted)},
		"access":           {"holder": "external:" + unlisted},
	} {
		if status, _, _ := f.send(t, profile, change); status != http.StatusBadRequest {
			t.Errorf("%s, %v: not refused: %d", profile, change, status)
		}
	}
	for _, e := range f.entries {
		f.revoke(t, e)
	}
	if got := strings.Count(audited.String(), "event.name=certificate.revoked "); got != len(f.entries) {
		t.Errorf("%d revocations in the audit, not %d", got, len(f.entries))
	}
	for where, text := range map[string]string{"audit": audited.String(), "logs": f.logs.String()} {
		if repeats(text, "87654321") {
			t.Errorf("the %s have the number:\n%s", where, text)
		}
	}
}
