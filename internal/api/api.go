// Package api is the administration API of the CA, for the console's backend.
// It answers on the internal network only (fikua-docs ADR 0024, section 2).
package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/fikua/fikua-ca-service/internal/audit"
	"github.com/fikua/fikua-ca-service/internal/auth"
	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/service"
)

const maxBody = 64 << 10 // a CSR and a subject

type handlers struct {
	service  *service.Service
	register *register.Register
	tokens   *auth.Verifier
	log      *slog.Logger
	now      func() time.Time
}

// New is the whole HTTP surface: /health without a token, the rest with one.
func New(s *service.Service, store *register.Register, tokens *auth.Verifier, log *slog.Logger) http.Handler {
	h := &handlers{service: s, register: store, tokens: tokens, log: log, now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /admin/v1/me", h.administrator(h.me))
	mux.HandleFunc("GET /admin/v1/authorities", h.administrator(h.authorities))
	mux.HandleFunc("GET /admin/v1/test-documents", h.administrator(h.testDocuments))
	mux.HandleFunc("GET /admin/v1/certificates", h.administrator(h.certificates))
	mux.HandleFunc("GET /admin/v1/certificates/{id}", h.administrator(h.certificate))
	mux.HandleFunc("POST /admin/v1/certificates", h.administrator(h.issue))
	mux.HandleFunc("POST /admin/v1/certificates/{id}/revocation", h.administrator(h.revoke))
	return mux
}

type handler func(w http.ResponseWriter, r *http.Request, admin auth.Administrator)

// administrator asks for the token before anything reads the request.
func (h *handlers) administrator(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin, err := h.tokens.Administrator(r)
		switch {
		case err == nil:
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			next(w, r, admin)
		case errors.Is(err, auth.ErrForbidden):
			audit.AuthRejected(r.Context(), audit.NotInGroup, admin.ID)
			h.refuse(w, http.StatusForbidden, "forbidden", "")
		case errors.Is(err, auth.ErrUnavailable):
			h.log.ErrorContext(r.Context(), "a token cannot be checked", "error.type", "realm_unavailable", "error.message", err.Error())
			h.refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", "")
		default:
			audit.AuthRejected(r.Context(), audit.InvalidToken, "")
			h.refuse(w, http.StatusUnauthorized, "unauthorized", "")
		}
	}
}

func (h *handlers) me(w http.ResponseWriter, _ *http.Request, admin auth.Administrator) {
	h.write(w, http.StatusOK, map[string]string{"id": admin.ID, "name": admin.Name})
}

type authorityView struct {
	ID          string       `json:"id"`
	Root        bool         `json:"root"`
	Profiles    []ca.Profile `json:"profiles"`
	Certificate string       `json:"certificate"` // its identifier in the register
	Subject     string       `json:"subject"`
	NotAfter    time.Time    `json:"not_after"`
	URL         string       `json:"url"` // and .crt or .crl
	CRL         crlView      `json:"crl"`
}

type crlView struct {
	Number     string    `json:"number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	Entries    int       `json:"entries"`
}

func (h *handlers) authorities(w http.ResponseWriter, r *http.Request, _ auth.Administrator) {
	list, err := h.register.Authorities(r.Context())
	if err != nil {
		h.fail(w, r, "authority.list", err)
		return
	}
	views := make([]authorityView, 0, len(list))
	for _, a := range list {
		subject, err := register.Name(a.Certificate.RawSubject)
		if err != nil {
			h.fail(w, r, "authority.list", err)
			return
		}
		profiles := h.service.Profiles(a.ID)
		if profiles == nil {
			profiles = []ca.Profile{}
		}
		views = append(views, authorityView{
			ID: a.ID, Root: a.Root, Profiles: profiles, Subject: subject, NotAfter: a.Certificate.NotAfter,
			Certificate: hex.EncodeToString(register.Entry{Certificate: a.Certificate}.ID()), URL: h.service.URL(a.ID),
			CRL: crlView{
				Number: a.CRL.Number.String(), ThisUpdate: a.CRL.ThisUpdate, NextUpdate: a.CRL.NextUpdate,
				Entries: len(a.CRL.RevokedCertificateEntries),
			},
		})
	}
	h.write(w, http.StatusOK, views)
}

type certificateView struct {
	ID         string          `json:"id"`        // SHA-256 of the certificate
	Authority  string          `json:"authority"` // empty: only registered
	Profile    ca.Profile      `json:"profile"`
	Status     register.Status `json:"status"`
	Serial     string          `json:"serial"`
	Issuer     string          `json:"issuer"`
	Subject    string          `json:"subject"`
	NotBefore  time.Time       `json:"not_before"`
	NotAfter   time.Time       `json:"not_after"`
	Holder     string          `json:"holder"`
	ApprovedBy string          `json:"approved_by"`
	CSRSHA256  string          `json:"csr_sha256,omitempty"`
	Revocation *revocationView `json:"revocation,omitempty"`
	// Only of one certificate: itself and, if this PKI issued it, its CAs.
	PEM   string   `json:"pem,omitempty"`
	Chain []string `json:"chain,omitempty"`
	// Only of a revocation: false if the new CRL is still to come.
	CRLPublished *bool `json:"crl_published,omitempty"`
}

type revocationView struct {
	At     time.Time `json:"at"`
	Reason ca.Reason `json:"reason"`
	By     string    `json:"by"`
}

func (h *handlers) view(e register.Entry) (certificateView, error) {
	issuer, err := register.Name(e.Certificate.RawIssuer)
	if err != nil {
		return certificateView{}, err
	}
	subject, err := register.Name(e.Certificate.RawSubject)
	if err != nil {
		return certificateView{}, err
	}
	v := certificateView{
		ID: hex.EncodeToString(e.ID()), Authority: e.Authority, Profile: e.Profile, Status: e.Status(h.now()),
		Serial: register.Serial(e.Certificate.SerialNumber), Issuer: issuer, Subject: subject,
		NotBefore: e.Certificate.NotBefore, NotAfter: e.Certificate.NotAfter,
		Holder: e.Holder, ApprovedBy: e.ApprovedBy, CSRSHA256: hex.EncodeToString(e.CSRSHA256),
	}
	if r := e.Revocation; r != nil {
		v.Revocation = &revocationView{At: r.At, Reason: r.Reason, By: r.By}
	}
	return v, nil
}

func (h *handlers) certificates(w http.ResponseWriter, r *http.Request, _ auth.Administrator) {
	const operation = "certificate.list"
	list, err := h.register.Entries(r.Context())
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	views := make([]certificateView, 0, len(list))
	for _, e := range list {
		v, err := h.view(e)
		if err != nil {
			h.fail(w, r, operation, err)
			return
		}
		views = append(views, v)
	}
	h.write(w, http.StatusOK, views)
}

// identifier reads {id}; a wrong one is a certificate that is not there.
func identifier(r *http.Request) ([]byte, error) {
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil {
		return nil, register.ErrNotFound
	}
	return id, nil
}

func (h *handlers) certificate(w http.ResponseWriter, r *http.Request, _ auth.Administrator) {
	const operation = "certificate.read"
	id, err := identifier(r)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	entry, err := h.register.Entry(r.Context(), id)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	h.detail(w, r, operation, http.StatusOK, entry)
}

// detail answers with one certificate and its chain, the issuing CA first.
func (h *handlers) detail(w http.ResponseWriter, r *http.Request, operation string, status int, entry register.Entry) {
	v, err := h.view(entry)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	chain, err := h.service.Chain(r.Context(), entry)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	v.PEM = toPEM(entry.Certificate.Raw)
	for _, c := range chain {
		v.Chain = append(v.Chain, toPEM(c.Raw))
	}
	h.write(w, status, v)
}

func toPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// testDocuments that a person can have, for the console to say them first.
func (h *handlers) testDocuments(w http.ResponseWriter, _ *http.Request, _ auth.Administrator) {
	d := h.service.TestDocuments()
	h.write(w, http.StatusOK, struct {
		Documents      []string `json:"documents"`
		PassportPrefix string   `json:"passport_prefix"`
	}{d.List(), d.PassportPrefix()})
}

type entityBody struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

type issueBody struct {
	Profile     ca.Profile     `json:"profile"`
	Environment ca.Environment `json:"environment"`
	Holder      string         `json:"holder"`
	CSR         string         `json:"csr"` // PEM
	Person      *struct {
		GivenName       string      `json:"given_name"`
		Surname         string      `json:"surname"`
		NationalID      string      `json:"national_id"`
		Passport        string      `json:"passport"`
		PassportCountry string      `json:"passport_country"`
		Entity          *entityBody `json:"entity"`
	} `json:"person"`
	Legal *struct {
		Country    string     `json:"country"`
		Entity     entityBody `json:"entity"`
		Unit       string     `json:"unit"`
		CommonName string     `json:"common_name"`
	} `json:"legal"`
	Contact *struct {
		Host   string   `json:"host"`
		URIs   []string `json:"uris"`
		Emails []string `json:"emails"`
		// Service is its address in the national register.
		Service string `json:"service"`
	} `json:"contact"`
}

func (b issueBody) request() (service.Request, error) {
	r := service.Request{Profile: b.Profile, Environment: b.Environment, Holder: b.Holder}
	block, rest := pem.Decode([]byte(b.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) > 0 {
		return r, invalidBody("csr is not one PEM certificate request")
	}
	r.CSR = block.Bytes
	if p := b.Person; p != nil {
		r.Person = &ca.Person{
			Given: p.GivenName, Surname: p.Surname, NationalID: p.NationalID,
			Passport: p.Passport, PassportFrom: p.PassportCountry,
		}
		if p.Entity != nil {
			r.Person.Entity = &ca.Entity{Name: p.Entity.Name, ID: p.Entity.ID}
		}
	}
	if l := b.Legal; l != nil {
		r.Legal = &ca.Legal{
			Country: l.Country, Entity: ca.Entity{Name: l.Entity.Name, ID: l.Entity.ID}, Unit: l.Unit, Name: l.CommonName,
		}
	}
	if c := b.Contact; c != nil {
		r.Contact = &ca.Contact{Host: c.Host, URIs: c.URIs, Emails: c.Emails, Service: c.Service}
	}
	return r, nil
}

func (h *handlers) issue(w http.ResponseWriter, r *http.Request, admin auth.Administrator) {
	const operation = "certificate.issue"
	var body issueBody
	if err := read(r, &body); err != nil {
		h.fail(w, r, operation, err)
		return
	}
	request, err := body.request()
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	entry, err := h.service.Issue(r.Context(), admin.ID, request)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	audit.Count(r.Context(), operation, "success", "")
	h.detail(w, r, operation, http.StatusCreated, entry)
}

func (h *handlers) revoke(w http.ResponseWriter, r *http.Request, admin auth.Administrator) {
	const operation = "certificate.revoke"
	var body struct {
		Reason ca.Reason `json:"reason"`
	}
	if err := read(r, &body); err != nil {
		h.fail(w, r, operation, err)
		return
	}
	id, err := identifier(r)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	entry, published, err := h.service.Revoke(r.Context(), admin.ID, id, body.Reason)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	audit.Count(r.Context(), operation, "success", "")
	v, err := h.view(entry)
	if err != nil {
		h.fail(w, r, operation, err)
		return
	}
	v.CRLPublished = &published
	h.write(w, http.StatusOK, v)
}

// health follows OBS-17: only statuses leave the service.
func (h *handlers) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	type check []map[string]string
	status, code := "pass", http.StatusOK
	database, crl := "pass", "pass"
	fresh, err := h.service.Health(ctx)
	switch {
	case err != nil:
		status, database, crl, code = "fail", "fail", "warn", http.StatusServiceUnavailable
	case !fresh:
		status, crl = "warn", "warn"
	}
	w.Header().Set("Content-Type", "application/health+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "checks": map[string]check{
		"postgres:connection": {{"status": database}}, "crl:freshness": {{"status": crl}},
	}})
}

// errBody is a request that cannot be read.
type errBody struct{ text string }

func (e errBody) Error() string { return e.text }

func invalidBody(text string) error { return errBody{text} }

func read(r *http.Request, into any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return invalidBody("the body is not the JSON of this operation")
	}
	if decoder.More() {
		return invalidBody("the body has more than one JSON value")
	}
	return nil
}

// fail answers an error and, if it is the service's, logs it. The texts of the
// request's own errors are written for the administrator and have no values of it.
func (h *handlers) fail(w http.ResponseWriter, r *http.Request, operation string, err error) {
	var body errBody
	status, code, text := http.StatusInternalServerError, "internal", ""
	switch {
	case errors.As(err, &body), errors.Is(err, ca.ErrInvalid):
		status, code, text = http.StatusBadRequest, "invalid_request", err.Error()
	case errors.Is(err, register.ErrNotFound):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, register.ErrRevoked):
		status, code = http.StatusConflict, "already_revoked"
	case errors.Is(err, register.ErrOffline):
		status, code = http.StatusConflict, "offline_ca"
	}
	if status == http.StatusInternalServerError {
		h.log.ErrorContext(r.Context(), "operation failed", "operation", operation, "error.type", code, "error.message", err.Error())
		audit.Count(r.Context(), operation, "error", code)
	} else {
		audit.Count(r.Context(), operation, "rejected", code)
	}
	h.refuse(w, status, code, text)
}

func (h *handlers) refuse(w http.ResponseWriter, status int, code, text string) {
	body := map[string]string{"error": code}
	if text != "" {
		body["error_description"] = text
	}
	h.write(w, status, body)
}

func (h *handlers) write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // the client has gone
}
