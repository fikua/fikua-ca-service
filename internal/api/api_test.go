package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"github.com/go-jose/go-jose/v4/jwt"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log/global"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/service"
	"github.com/fikua/fikua-ca-service/internal/testpki"
)

const (
	issuer   = "https://auth.test/realms/fikua"
	audience = "https://console.test"
	adminID  = "admin-subject"
)

// events keeps the audit events that the API emits.
type events struct {
	sync.Mutex
	list []map[string]string
}

func (e *events) OnEmit(_ context.Context, r *sdklog.Record) error { return e.add(r) }
func (e *events) Shutdown(context.Context) error                   { return nil }
func (e *events) ForceFlush(context.Context) error                 { return nil }

func (e *events) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }

func (e *events) add(r *sdklog.Record) error {
	e.Lock()
	defer e.Unlock()
	event := map[string]string{}
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		event[string(kv.Key)] = kv.Value.Emit()
		return true
	})
	e.list = append(e.list, event)
	return nil
}

// take returns the events since the last call.
func (e *events) take() []map[string]string {
	e.Lock()
	defer e.Unlock()
	list := e.list
	e.list = nil
	return list
}

type fixture struct {
	handler http.Handler
	key     *ecdsa.PrivateKey // the realm's
	realm   *bool             // whether it answers
	crlDir  string
	events  *events
	cas     map[string]*testpki.CA
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	store, err := register.Open(t.Context(), testpki.Connect(t))
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{crlDir: t.TempDir(), events: &events{}, cas: map[string]*testpki.CA{}, realm: new(bool)}
	*f.realm = true
	var s register.Snapshot
	add := func(id, parent string, serial int64) {
		c := testpki.NewCA(id, serial, f.cas[parent])
		f.cas[id] = c
		crl := testpki.Must(testpki.Must(ca.New(c.Certificate, c.Key, "")).CRL(big.NewInt(10), nil))
		s.Authorities = append(s.Authorities, register.Authority{ID: id, Root: parent == "", Certificate: c.Certificate, CRL: crl})
		if parent == "" {
			parent = id
		}
		s.Entries = append(s.Entries, register.Entry{Authority: parent, Profile: register.ProfileIssuingCA, ApprovedBy: "pki.sh", Certificate: c.Certificate})
	}
	add("sandbox-qtsp/root", "", 1)
	add("sandbox-qtsp/ca-persons", "sandbox-qtsp/root", 2)
	add("sandbox-qtsp/ca-seals", "sandbox-qtsp/root", 3)
	add("sandbox-access/root", "", 4)
	add("sandbox-access/ca-access-dev", "sandbox-access/root", 5)
	if _, err := store.Import(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	keys := func(token, key string) (crypto.Signer, error) { return f.cas[token+"/"+key].Key, nil }
	authority, err := service.New(t.Context(), store, keys, "http://pki.test", f.crlDir, ca.TestDocuments{}, service.Options{}, log)
	if err != nil {
		t.Fatal(err)
	}

	f.key = testpki.Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !*f.realm {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k", Algorithm: "ES256"}}})
	}))
	t.Cleanup(realm.Close)
	f.handler = New(authority, store, auth.NewVerifier(t.Context(), realm.Client(), issuer, realm.URL, audience, "pki-operators"), log)

	before := global.GetLoggerProvider()
	global.SetLoggerProvider(sdklog.NewLoggerProvider(sdklog.WithProcessor(f.events)))
	t.Cleanup(func() { global.SetLoggerProvider(before) })
	return f
}

type claims = map[string]any

func (f fixture) token(change claims) string {
	c := claims{
		"iss": issuer, "aud": audience, "sub": adminID, "name": "Admin", "exp": time.Now().Add(time.Minute).Unix(),
		"groups": []string{"pki-operators"},
	}
	for k, v := range change {
		c[k] = v
	}
	signer := testpki.Must(jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: f.key, KeyID: "k"}}, nil))
	return testpki.Must(jwt.Signed(signer).Claims(c).Serialize())
}

func (f fixture) call(t *testing.T, token, method, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	var in []byte
	switch b := body.(type) {
	case nil:
	case string:
		in = []byte(b)
	default:
		in = testpki.Must(json.Marshal(b))
	}
	r := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(in))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.Bytes()
}

func csr() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: testpki.CSR()}))
}

type object = map[string]any

func legal() object {
	return object{"country": "ES", "entity": object{"name": "Entitat", "id": "VATES-B00000000"}, "common_name": "Servei"}
}

func parse(t *testing.T, text any) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(text.(string)))
	if block == nil {
		t.Fatalf("not a PEM: %v", text)
	}
	return testpki.Must(x509.ParseCertificate(block.Bytes))
}

type issuance struct {
	body      object
	authority string
	holder    string
	subject   []string // what it must have
}

func TestIssueAndRevoke(t *testing.T) {
	f := newFixture(t)
	person := object{"given_name": "Núria", "surname": "Prova", "national_id": "99999999R"}
	corporate := object{"given_name": "Núria", "surname": "Prova", "passport": "TEST12345", "passport_country": "FR",
		"entity": object{"name": "Entitat", "id": "VATES-B00000000"}}
	for name, c := range map[string]issuance{
		"person":    {object{"profile": "person", "person": person}, "sandbox-qtsp/ca-persons", "p12:console", []string{"IDCES-99999999R"}},
		"corporate": {object{"profile": "person_corporate", "person": corporate}, "sandbox-qtsp/ca-persons", "p12:console", []string{"PASFR-TEST12345", "O=Entitat"}},
		"seal": {object{"profile": "seal", "environment": "stg", "holder": "fikua-sign:x-stg-001", "legal": legal()},
			"sandbox-qtsp/ca-seals", "fikua-sign:x-stg-001", []string{"CN=Servei STG (TEST)"}},
		"wallet": {object{"profile": "wallet", "holder": "external:wallet", "legal": legal()},
			"sandbox-qtsp/ca-seals", "external:wallet", []string{"CN=Servei"}},
		"access": {object{"profile": "access", "environment": "dev", "holder": "external:verifier", "legal": legal(),
			"contact": object{"host": "verifier.test", "uris": []string{"https://verifier.test/help"}}},
			"sandbox-access/ca-access-dev", "external:verifier", []string{"CN=Servei"}},
	} {
		t.Run(name, func(t *testing.T) {
			f.events.take()
			id, leaf := f.checkIssue(t, c)
			f.checkRevoke(t, c.authority, id, leaf)
		})
	}
}

func (f fixture) checkIssue(t *testing.T, c issuance) (string, *x509.Certificate) {
	t.Helper()
	c.body["csr"] = csr()
	status, got, raw := f.call(t, f.token(nil), "POST", "/admin/v1/certificates", c.body)
	if status != http.StatusCreated {
		t.Fatalf("%d: %s", status, raw)
	}
	if got["authority"] != c.authority || got["holder"] != c.holder || got["approved_by"] != adminID || got["status"] != "valid" {
		t.Errorf("answer: %v", got)
	}
	for _, text := range c.subject {
		if !strings.Contains(got["subject"].(string), text) {
			t.Errorf("subject %v without %s", got["subject"], text)
		}
	}
	issuing, root := f.cas[c.authority].Certificate, f.cas[strings.Split(c.authority, "/")[0]+"/root"].Certificate
	if chain := got["chain"].([]any); len(chain) != 2 || !parse(t, chain[0]).Equal(issuing) || !parse(t, chain[1]).Equal(root) {
		t.Errorf("chain: %v", chain)
	}
	leaf := parse(t, got["pem"])
	if err := leaf.CheckSignatureFrom(issuing); err != nil {
		t.Error(err)
	}
	if leaf.CRLDistributionPoints[0] != "http://pki.test/"+c.authority+".crl" {
		t.Errorf("CRL address: %v", leaf.CRLDistributionPoints)
	}
	want := object{"event.domain": "audit", "event.name": "certificate.issued", "admin.id": adminID, "ca.id": c.authority,
		"certificate.serial": got["serial"], "certificate.profile": c.body["profile"], "csr.sha256": got["csr_sha256"]}
	if list := f.events.take(); len(list) != 1 || !same(list[0], want) {
		t.Errorf("events: %v", list)
	}
	return got["id"].(string), leaf
}

func (f fixture) checkRevoke(t *testing.T, authority, id string, leaf *x509.Certificate) {
	t.Helper()
	path, body := "/admin/v1/certificates/"+id+"/revocation", object{"reason": "superseded"}
	status, got, raw := f.call(t, f.token(nil), "POST", path, body)
	if status != http.StatusOK || got["status"] != "revoked" || got["crl_published"] != true {
		t.Fatalf("%d: %s", status, raw)
	}
	crl := testpki.Must(x509.ParseRevocationList(testpki.Must(os.ReadFile(filepath.Join(f.crlDir, authority+".crl")))))
	if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
		return e.SerialNumber.Cmp(leaf.SerialNumber) == 0
	}) {
		t.Error("the published CRL does not have it")
	}
	list := f.events.take()
	if len(list) != 2 || list[0]["event.name"] != "certificate.revoked" || list[0]["reason"] != "superseded" ||
		list[1]["event.name"] != "crl.issued" || list[1]["crl.number"] != crl.Number.String() {
		t.Errorf("events: %v", list)
	}
	if status, got, _ := f.call(t, f.token(nil), "POST", path, body); status != http.StatusConflict || got["error"] != "already_revoked" {
		t.Errorf("revoked twice: %d %v", status, got)
	}
}

func same(got map[string]string, want object) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func TestIssueRefuses(t *testing.T) {
	f := newFixture(t)
	admin := f.token(nil)
	person := object{"given_name": "Núria", "surname": "Prova", "national_id": "99999999R"}
	contact := object{"host": "verifier.test", "uris": []string{"https://verifier.test/help"}}
	for name, body := range map[string]any{
		"not JSON":                      "{",
		"two values":                    "{} {}",
		"an unknown field":              object{"profile": "person", "person": person, "subject": "CN=x"},
		"no profile":                    object{"person": person},
		"a CA":                          object{"profile": "issuing_ca", "legal": legal()},
		"a person's wrong letter":       object{"profile": "person", "person": object{"given_name": "N", "surname": "P", "national_id": "99999999A"}},
		"a person without data":         object{"profile": "person"},
		"a person with a holder":        object{"profile": "person", "person": person, "holder": "external:x"},
		"a corporate without entity":    object{"profile": "person_corporate", "person": person},
		"a seal without holder":         object{"profile": "seal", "legal": legal()},
		"a seal with a contact":         object{"profile": "seal", "holder": "external:x", "legal": legal(), "contact": contact},
		"an access without contact":     object{"profile": "access", "environment": "dev", "holder": "external:x", "legal": legal()},
		"an access without environment": object{"profile": "access", "holder": "external:x", "legal": legal(), "contact": contact},
		"an environment without CA":     object{"profile": "access", "environment": "pro", "holder": "external:x", "legal": legal(), "contact": contact},
	} {
		if b, ok := body.(object); ok {
			b["csr"] = csr()
		}
		status, got, raw := f.call(t, admin, "POST", "/admin/v1/certificates", body)
		if status != http.StatusBadRequest || got["error"] != "invalid_request" || got["error_description"] == "" {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	for name, text := range map[string]string{"no CSR": "", "two CSRs": csr() + csr(), "a key": "-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----\n"} {
		if status, _, raw := f.call(t, admin, "POST", "/admin/v1/certificates", object{"profile": "person", "person": person, "csr": text}); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	if status, _, _ := f.call(t, admin, "POST", "/admin/v1/certificates", `{"csr":"`+strings.Repeat("x", maxBody)+`"}`); status != http.StatusBadRequest {
		t.Errorf("a body too big: %d", status)
	}
	if list := f.events.take(); len(list) != 0 {
		t.Errorf("events of what was not issued: %v", list)
	}
}

func TestRead(t *testing.T) {
	f := newFixture(t)
	admin := f.token(nil)
	if status, got, _ := f.call(t, admin, "GET", "/admin/v1/me", nil); status != http.StatusOK || got["id"] != adminID || got["name"] != "Admin" {
		t.Errorf("me: %d %v", status, got)
	}
	_, _, raw := f.call(t, admin, "GET", "/admin/v1/authorities", nil)
	var authorities []authorityView
	if err := json.Unmarshal(raw, &authorities); err != nil || len(authorities) != 5 {
		t.Fatalf("authorities: %v %s", err, raw)
	}
	if a := authorities[0]; a.ID != "sandbox-access/ca-access-dev" || a.Root || len(a.Profiles) != 1 || a.CRL.Number != "10" ||
		a.URL != "http://pki.test/sandbox-access/ca-access-dev" {
		t.Errorf("authority: %+v", a)
	}
	_, _, raw = f.call(t, admin, "GET", "/admin/v1/certificates", nil)
	var list []certificateView
	if err := json.Unmarshal(raw, &list); err != nil || len(list) != 5 || list[0].PEM != "" {
		t.Fatalf("certificates: %v %s", err, raw)
	}
	// The authorities' identifier is the one of the register.
	status, got, _ := f.call(t, admin, "GET", "/admin/v1/certificates/"+authorities[0].Certificate, nil)
	if status != http.StatusOK || got["authority"] != "sandbox-access/root" || len(got["chain"].([]any)) != 1 {
		t.Errorf("an issuing CA: %d %v", status, got)
	}
	// The roots and what they sign are the operator's, offline.
	status, got, _ = f.call(t, admin, "POST", "/admin/v1/certificates/"+authorities[0].Certificate+"/revocation", object{"reason": "superseded"})
	if status != http.StatusConflict || got["error"] != "offline_ca" {
		t.Errorf("an issuing CA was revoked: %d %v", status, got)
	}
	if status, _, _ := f.call(t, admin, "POST", "/admin/v1/certificates/00/revocation", object{"why": "x"}); status != http.StatusBadRequest {
		t.Errorf("a wrong revocation: %d", status)
	}
	if status, _, raw := f.call(t, "", "GET", "/health", nil); status != http.StatusOK || !strings.Contains(string(raw), `"status":"pass"}`) {
		t.Errorf("health: %d %s", status, raw)
	}
}

func TestNotInTheRegister(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"00", "x"} {
		path := "/admin/v1/certificates/" + id
		if status, _, _ := f.call(t, f.token(nil), "GET", path, nil); status != http.StatusNotFound {
			t.Errorf("certificate %s: %d", id, status)
		}
		if status, _, _ := f.call(t, f.token(nil), "POST", path+"/revocation", object{"reason": "superseded"}); status != http.StatusNotFound {
			t.Errorf("revocation of %s: %d", id, status)
		}
	}
}

// Every operation asks for the token and the group.
func TestOnlyAdministrators(t *testing.T) {
	f := newFixture(t)
	operations := [][2]string{
		{"GET", "/admin/v1/me"}, {"GET", "/admin/v1/authorities"}, {"GET", "/admin/v1/certificates"},
		{"GET", "/admin/v1/certificates/00"}, {"POST", "/admin/v1/certificates"}, {"POST", "/admin/v1/certificates/00/revocation"},
	}
	another := testpki.Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	for name, c := range map[string]struct {
		token  string
		status int
		reason string
	}{
		"no token":         {"", 401, "invalid_token"},
		"not a token":      {"x", 401, "invalid_token"},
		"another key":      {fixture{key: another}.token(nil), 401, "invalid_token"},
		"another issuer":   {f.token(claims{"iss": "https://auth.test/realms/dss"}), 401, "invalid_token"},
		"another audience": {f.token(claims{"aud": "fikua-sign-web"}), 401, "invalid_token"},
		"expired":          {f.token(claims{"exp": time.Now().Add(-time.Hour).Unix()}), 401, "invalid_token"},
		"no subject":       {f.token(claims{"sub": ""}), 401, "invalid_token"},
		"another group":    {f.token(claims{"groups": []string{"dss-admins"}}), 403, "not_in_group"},
		"no groups":        {f.token(claims{"groups": nil}), 403, "not_in_group"},
	} {
		for _, o := range operations {
			f.events.take()
			if status, _, raw := f.call(t, c.token, o[0], o[1], nil); status != c.status {
				t.Errorf("%s, %v: %d %s", name, o, status, raw)
			}
			list := f.events.take()
			if len(list) != 1 || list[0]["event.name"] != "auth.rejected" || list[0]["reason"] != c.reason ||
				(list[0]["admin.id"] == adminID) != (c.status == 403) {
				t.Errorf("%s: events %v", name, list)
			}
		}
	}
}

// A realm that does not answer is not a refused token.
func TestRealmUnavailable(t *testing.T) {
	f := newFixture(t)
	*f.realm = false
	if status, _, raw := f.call(t, f.token(nil), "GET", "/admin/v1/me", nil); status != http.StatusServiceUnavailable {
		t.Errorf("%d %s", status, raw)
	}
	if list := f.events.take(); len(list) != 0 {
		t.Errorf("events: %v", list)
	}
}

func TestDatabaseUnavailable(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for path, status := range map[string]int{"/health": 503, "/admin/v1/certificates": 500, "/admin/v1/authorities": 500} {
		r := httptest.NewRequestWithContext(ctx, "GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+f.token(nil))
		w := httptest.NewRecorder()
		// The realm's keys are already known.
		f.call(t, f.token(nil), "GET", "/admin/v1/me", nil)
		f.handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}
