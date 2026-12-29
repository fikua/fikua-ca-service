package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log/global"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/config"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/service"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

// Acceptance tests: the CA only certifies test documents. Every document here
// is invented.

const (
	personsCA = "sandbox-qtsp/ca-persons"
	// configured is a list of authorised documents, as in TEST_DOCUMENTS.
	configured = "IDCES-12345678Z,PASFR-AB12345"
	// unlisted has the right letter, but nobody has authorised it.
	unlisted = "87654321X"
)

// lines is a log that requests can write to at the same time.
type lines struct {
	sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	return l.text.Write(p)
}

func (l *lines) String() string {
	l.Lock()
	defer l.Unlock()
	return l.text.String()
}

// trail is all that goes to the audit archive: the body of each event too.
type trail struct{ lines }

func (a *trail) OnEmit(_ context.Context, r *sdklog.Record) error {
	text := r.Body().Emit()
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		text += " " + string(kv.Key) + "=" + kv.Value.Emit()
		return true
	})
	_, err := a.Write([]byte(text + "\n"))
	return err
}
func (a *trail) Shutdown(context.Context) error                         { return nil }
func (a *trail) ForceFlush(context.Context) error                       { return nil }
func (a *trail) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }

type documentsFixture struct {
	fixture
	logs     *lines
	previous *x509.Certificate // in the register before the rule, with the unlisted document
}

func documents(t *testing.T, list string) ca.TestDocuments {
	t.Helper()
	d, err := ca.ParseTestDocuments(list)
	if err != nil {
		t.Fatalf("the list %q: %v", list, err)
	}
	return d
}

// newDocumentsFixture is newFixture with authorised documents, the logs, and a
// register that already had a person with a document that is not authorised.
func newDocumentsFixture(t *testing.T, authorised ca.TestDocuments) documentsFixture {
	t.Helper()
	f := documentsFixture{fixture: newFixture(t), logs: &lines{}}
	persons := f.cas[personsCA]
	template := &x509.Certificate{
		SerialNumber: big.NewInt(77), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		Subject: pkix.Name{Country: []string{"ES"}, CommonName: "Antiga Persona", SerialNumber: "IDCES-" + unlisted},
	}
	der := testpki.Must(x509.CreateCertificate(rand.Reader, template, persons.Certificate, &persons.Key.PublicKey, persons.Key))
	f.previous = testpki.Must(x509.ParseCertificate(der))

	store := testpki.Must(register.Open(t.Context(), testpki.Connect(t)))
	var s register.Snapshot
	for id, c := range f.cas {
		crl := testpki.Must(testpki.Must(ca.New(c.Certificate, c.Key, "")).CRL(big.NewInt(10), nil))
		s.Authorities = append(s.Authorities, register.Authority{ID: id, Root: strings.HasSuffix(id, "/root"), Certificate: c.Certificate, CRL: crl})
		s.Entries = append(s.Entries, register.Entry{
			Authority: strings.Split(id, "/")[0] + "/root", Profile: register.ProfileIssuingCA, ApprovedBy: "pki.sh", Certificate: c.Certificate,
		})
	}
	s.Entries = append(s.Entries, register.Entry{Authority: personsCA, Profile: ca.ProfilePerson, ApprovedBy: "pki.sh", Certificate: f.previous})
	if _, err := store.Import(t.Context(), s); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	keys := func(token, key string) (crypto.Signer, error) { return f.cas[token+"/"+key].Key, nil }
	authority, err := service.New(t.Context(), store, keys, "http://pki.test", f.crlDir, authorised, service.Options{}, log)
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

// issue asks for a certificate of the person, with an entity if it is corporate.
func (f documentsFixture) issue(t *testing.T, document object, corporate bool) (int, object, []byte) {
	t.Helper()
	person := object{"given_name": "Núria", "surname": "Prova"}
	for k, v := range document {
		person[k] = v
	}
	profile := "person"
	if corporate {
		profile = "person_corporate"
		person["entity"] = object{"name": "Entitat", "id": "VATES-B00000000"}
	}
	return f.call(t, f.token(nil), "POST", "/admin/v1/certificates", object{"profile": profile, "person": person, "csr": csr()})
}

func (f documentsFixture) registered(t *testing.T) []certificateView {
	t.Helper()
	status, _, raw := f.call(t, f.token(nil), "GET", "/admin/v1/certificates", nil)
	var list []certificateView
	if err := json.Unmarshal(raw, &list); status != http.StatusOK || err != nil {
		t.Fatalf("the register: %d %v %s", status, err, raw)
	}
	return list
}

func dni(number string) object { return object{"national_id": number} }

func pass(country, number string) object {
	return object{"passport_country": country, "passport": number}
}

// Example 1: a test document, or one of the authorised list, is certified as before.
func TestExample1TestDocumentsAreIssued(t *testing.T) {
	f := newDocumentsFixture(t, documents(t, configured))
	none := newDocumentsFixture(t, ca.TestDocuments{})
	for name, c := range map[string]struct {
		f        documentsFixture
		document object
		want     string
	}{
		"DNI of nines":                       {f, dni("99999999R"), "IDCES-99999999R"},
		"DNI of zeros":                       {f, dni("00000000T"), "IDCES-00000000T"},
		"NIE of zeros":                       {f, dni("X0000000T"), "IDCES-X0000000T"},
		"passport that starts with TEST":     {f, pass("PT", "TEST12345"), "PASPT-TEST12345"},
		"DNI on the list":                    {f, dni("12345678Z"), "IDCES-12345678Z"},
		"passport on the list":               {f, pass("FR", "AB12345"), "PASFR-AB12345"},
		"without a list, DNI of nines":       {none, dni("99999999R"), "IDCES-99999999R"},
		"without a list, DNI of zeros":       {none, dni("00000000T"), "IDCES-00000000T"},
		"without a list, NIE of zeros":       {none, dni("X0000000T"), "IDCES-X0000000T"},
		"without a list, passport with TEST": {none, pass("ES", "TEST1"), "PASES-TEST1"},
	} {
		for _, corporate := range []bool{false, true} {
			before := len(c.f.registered(t))
			status, got, raw := c.f.issue(t, c.document, corporate)
			if status != http.StatusCreated {
				t.Errorf("%s, corporate %t: %d %s", name, corporate, status, raw)
				continue
			}
			if leaf := parse(t, got["pem"]); leaf.Subject.SerialNumber != c.want || leaf.CheckSignatureFrom(c.f.cas[personsCA].Certificate) != nil {
				t.Errorf("%s, corporate %t: certificate of %q", name, corporate, leaf.Subject.SerialNumber)
			}
			if after := len(c.f.registered(t)); after != before+1 {
				t.Errorf("%s, corporate %t: %d certificates before, %d after", name, corporate, before, after)
			}
		}
	}
}

// Example 3: any other document sent straight to the CA is refused, nothing is
// registered, and neither the answer nor the logs repeat the number.
func TestExample3OtherDocumentsAreRefusedWithoutRepeatingThem(t *testing.T) {
	withList := newDocumentsFixture(t, documents(t, configured))
	none := newDocumentsFixture(t, ca.TestDocuments{})
	withList.events = none.events // the last fixture has the events of the process
	both := func(a, b object) object {
		out := object{}
		for _, o := range []object{a, b} {
			for k, v := range o {
				out[k] = v
			}
		}
		return out
	}
	for name, c := range map[string]struct {
		f        documentsFixture
		document object
		secret   string // the part that nobody may repeat
	}{
		"DNI with the right letter":                   {withList, dni(unlisted), "87654321"},
		"NIE with the right letter":                   {withList, dni("X1234567L"), "1234567"},
		"DNI with the wrong letter":                   {withList, dni("87654321A"), "87654321"},
		"DNI in lower case":                           {withList, dni("87654321x"), "87654321"},
		"DNI with a space before":                     {withList, dni(" 87654321X"), "87654321"},
		"DNI with a space inside":                     {withList, dni("87654321 X"), "87654321"},
		"DNI with a hyphen":                           {withList, dni("87654321-X"), "87654321"},
		"DNI as a JSON number":                        {withList, object{"national_id": 87654321}, "87654321"},
		"passport":                                    {withList, pass("FR", "ZX98765"), "ZX98765"},
		"passport in lower case":                      {withList, pass("FR", "zx98765"), "ZX98765"},
		"passport with TEST not at the start":         {withList, pass("FR", "ZX98765TEST"), "ZX98765"},
		"passport that starts almost with TEST":       {withList, pass("FR", "TES98765"), "TES98765"},
		"passport with a DNI that is not allowed":     {withList, pass("ES", unlisted), "87654321"},
		"passport with a DNI of the list":             {withList, pass("ES", "12345678Z"), "12345678"},
		"passport with the DNI of nines":              {withList, pass("ES", "99999999R"), "99999999"},
		"passport of the list, of another country":    {withList, pass("PT", "AB12345"), "AB12345"},
		"passport longer than the one of the list":    {withList, pass("FR", "AB123456"), "AB12345"},
		"passport with a foreign national number":     {withList, pass("PT", "123498765"), "123498765"},
		"DNI with the country of a passport":          {withList, both(dni(unlisted), object{"passport_country": "PT"}), "87654321"},
		"test DNI and a passport that is not allowed": {withList, both(dni("99999999R"), pass("FR", "ZX98765")), "ZX98765"},
		"test passport and a DNI that is not allowed": {withList, both(dni(unlisted), pass("FR", "TEST12345")), "87654321"},
		"without a list, DNI that others authorise":   {none, dni("12345678Z"), "12345678"},
		"without a list, passport others authorise":   {none, pass("FR", "AB12345"), "AB12345"},
	} {
		for _, corporate := range []bool{false, true} {
			before := len(c.f.registered(t))
			c.f.events.take()
			status, got, raw := c.f.issue(t, c.document, corporate)
			if status != http.StatusBadRequest || got["error"] != "invalid_request" || got["error_description"] == nil {
				t.Errorf("%s, corporate %t: %d %v", name, corporate, status, got["error"])
			}
			if strings.Contains(strings.ToUpper(string(raw)), c.secret) {
				t.Errorf("%s, corporate %t: the answer repeats the number", name, corporate)
			}
			if strings.Contains(strings.ToUpper(c.f.logs.String()), c.secret) {
				t.Errorf("%s, corporate %t: the logs repeat the number", name, corporate)
			}
			if after := len(c.f.registered(t)); after != before {
				t.Errorf("%s, corporate %t: %d certificates before, %d after", name, corporate, before, after)
			}
			if list := c.f.events.take(); len(list) != 0 {
				t.Errorf("%s, corporate %t: %d audit events of what was not issued", name, corporate, len(list))
			}
		}
	}
}

// Example 5: a certificate issued before with another document is still seen
// and can be revoked, and its revocation is in the published CRL.
func TestExample5EarlierCertificatesAreSeenAndRevoked(t *testing.T) {
	f := newDocumentsFixture(t, documents(t, configured))
	id := hex.EncodeToString(register.Entry{Certificate: f.previous}.ID())
	path := "/admin/v1/certificates/" + id
	seen := func(want register.Status) {
		t.Helper()
		list := f.registered(t)
		i := slices.IndexFunc(list, func(v certificateView) bool { return v.ID == id })
		if i < 0 || !strings.Contains(list[i].Subject, "IDCES-"+unlisted) || list[i].Status != want {
			t.Errorf("the list does not show it as %s: %+v", want, list)
		}
		status, got, raw := f.call(t, f.token(nil), "GET", path, nil)
		if status != http.StatusOK || got["status"] != string(want) || !parse(t, got["pem"]).Equal(f.previous) {
			t.Errorf("its page does not show it as %s: %d %s", want, status, raw)
		}
	}
	seen("valid")
	// The rule is on: the same document cannot be issued now.
	if status, _, _ := f.issue(t, dni(unlisted), false); status != http.StatusBadRequest {
		t.Errorf("the same document is issued again: %d", status)
	}
	status, got, raw := f.call(t, f.token(nil), "POST", path+"/revocation", object{"reason": "superseded"})
	if status != http.StatusOK || got["status"] != "revoked" || got["crl_published"] != true {
		t.Fatalf("revocation: %d %s", status, raw)
	}
	crl := testpki.Must(x509.ParseRevocationList(testpki.Must(os.ReadFile(filepath.Join(f.crlDir, personsCA+".crl")))))
	if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
		return e.SerialNumber.Cmp(f.previous.SerialNumber) == 0
	}) {
		t.Error("the published CRL does not have it")
	}
	seen("revoked")
}

// Must never happen: personal data in the audit archive, which cannot be corrected.
func TestNeverPersonalDataInTheAudit(t *testing.T) {
	f := newDocumentsFixture(t, documents(t, configured))
	audited := &trail{}
	before := global.GetLoggerProvider()
	global.SetLoggerProvider(sdklog.NewLoggerProvider(sdklog.WithProcessor(audited)))
	t.Cleanup(func() { global.SetLoggerProvider(before) })

	f.issue(t, dni(unlisted), false)
	f.issue(t, pass("FR", "ZX98765"), true)
	for _, document := range []object{dni("12345678Z"), pass("FR", "AB12345")} {
		status, got, raw := f.issue(t, document, true)
		if status != http.StatusCreated {
			t.Fatalf("%d %s", status, raw)
		}
		f.call(t, f.token(nil), "POST", "/admin/v1/certificates/"+got["id"].(string)+"/revocation", object{"reason": "superseded"})
	}
	id := hex.EncodeToString(register.Entry{Certificate: f.previous}.ID())
	f.call(t, f.token(nil), "POST", "/admin/v1/certificates/"+id+"/revocation", object{"reason": "superseded"})
	f.call(t, f.token(claims{"name": "Marta Operadora", "groups": nil}), "GET", "/admin/v1/test-documents", nil)

	text := audited.String()
	for event, want := range map[string]int{"certificate.issued": 2, "certificate.revoked": 3, "crl.issued": 3, "auth.rejected": 1} {
		if got := strings.Count(text, "event.name="+event+" "); got != want {
			t.Errorf("%d events %s, not %d", got, event, want)
		}
	}
	for _, personal := range []string{"87654321", "ZX98765", "12345678", "AB12345", "Núria", "Prova", "Antiga", "Persona", "Marta", "Operadora"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(personal)) {
			t.Errorf("the audit has %q:\n%s", personal, text)
		}
	}
}

// Examples 1 and 2: the console asks the CA which documents it can show.
func TestExample2TheCASaysWhichDocumentsAreAllowed(t *testing.T) {
	always := []string{"IDCES-99999999R", "IDCES-00000000T", "IDCES-X0000000T"}
	const path = "/admin/v1/test-documents"
	for name, c := range map[string]struct {
		f    documentsFixture
		want []string
	}{
		"without a list": {newDocumentsFixture(t, ca.TestDocuments{}), always},
		"with a list":    {newDocumentsFixture(t, documents(t, configured)), append(slices.Clone(always), strings.Split(configured, ",")...)},
	} {
		status, _, raw := c.f.call(t, c.f.token(nil), "GET", path, nil)
		var got struct {
			Documents      []string `json:"documents"`
			PassportPrefix string   `json:"passport_prefix"`
		}
		if err := json.Unmarshal(raw, &got); status != http.StatusOK || err != nil {
			t.Errorf("%s: %d %s", name, status, raw)
			continue
		}
		if !slices.Equal(got.Documents, c.want) || got.PassportPrefix != "TEST" {
			t.Errorf("%s: %s", name, raw)
		}
		if status, _, _ := c.f.call(t, "", "GET", path, nil); status != http.StatusUnauthorized {
			t.Errorf("%s, no token: %d", name, status)
		}
		if status, _, _ := c.f.call(t, c.f.token(claims{"groups": nil}), "GET", path, nil); status != http.StatusForbidden {
			t.Errorf("%s, not an operator: %d", name, status)
		}
	}
}

// Example 1: the list comes from the configuration of the CA. A wrong one stops
// the start, and the error names the variable but not the document.
func TestExample1TheListIsInTheConfiguration(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "postgres://db/fikua", "OIDC_ISSUER": issuer, "OIDC_JWKS_URL": "http://keycloak/certs",
		"OIDC_AUDIENCE": audience, "CRL_DIR": "/crl", "PKI_PUBLIC_URL": "http://pki.test", "PKCS11_PIN_SANDBOX_QTSP": "1234",
	} {
		t.Setenv(name, value)
	}
	read := func(list string) (config.Config, error) {
		t.Setenv("TEST_DOCUMENTS", list)
		return config.FromEnv([]string{"sandbox-qtsp"})
	}
	if _, err := read(""); err != nil {
		t.Errorf("the list is optional: %v", err)
	}
	for name, list := range map[string]string{
		"without the type":      unlisted,
		"without the letter":    "IDCES-87654321",
		"without the hyphen":    "IDCES87654321X",
		"after a right one":     "IDCES-12345678Z," + unlisted,
		"separated by ;":        "IDCES-12345678Z;IDCES-87654321X",
		"passport, no country":  "PAS-87654321",
		"passport, no document": "PASFR-",
	} {
		_, err := read(list)
		if err == nil || !strings.Contains(err.Error(), "TEST_DOCUMENTS") {
			t.Errorf("%s: the start does not stop because of the list: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "87654321") || strings.Contains(err.Error(), "12345678") {
			t.Errorf("%s: the error repeats the document", name)
		}
	}
	c, err := read(configured)
	if err != nil {
		t.Fatal(err)
	}
	f := newDocumentsFixture(t, c.TestDocuments)
	if status, _, raw := f.issue(t, dni("12345678Z"), false); status != http.StatusCreated {
		t.Errorf("a document of the list: %d %s", status, raw)
	}
	if status, _, _ := f.issue(t, dni(unlisted), false); status != http.StatusBadRequest {
		t.Errorf("a document that is not on the list: %d", status)
	}
}
