// Package service joins the CAs, the register and the published CRLs: issue,
// revoke and renew (fikua-docs ADR 0024, sections 4 and 5).
package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"

	"github.com/fikua/fikua-ca-service/internal/audit"
	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/ctlog"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/registrar"
)

// The issuing CAs, by their identifier in the register: <provider>/<folder>.
const (
	personsCA = "sandbox-qtsp/ca-persons"
	sealsCA   = "sandbox-qtsp/ca-seals"
	accessCA  = "sandbox-access/ca-access-" // and the environment
)

// Providers are the labels of the tokens, one per provider (ADR 0024, section 3).
var Providers = []string{"sandbox-qtsp", "sandbox-access"}

const (
	// crlEvery: a CRL is issued again every 24 hours and is valid 7 days.
	crlEvery = 24 * time.Hour
	// crlLate: a CRL this old has missed more than one renewal.
	crlLate = 2 * crlEvery
	// checkEvery: how often Run looks for something to renew or publish.
	checkEvery = 10 * time.Minute

	// p12Holder has the key of a test person: the browser made it, for the .p12
	// that the administrator delivers (ADR 0024, section 6).
	p12Holder = "p12:console"
)

func profilesOf(id string) []ca.Profile {
	switch {
	case id == personsCA:
		return []ca.Profile{ca.ProfilePerson, ca.ProfilePersonCorporate}
	case id == sealsCA:
		return []ca.Profile{ca.ProfileSeal, ca.ProfileWallet}
	case strings.HasPrefix(id, accessCA):
		return []ca.Profile{ca.ProfileAccess}
	default:
		return nil
	}
}

// KeySource gives the key of a CA: the token's label and the key's.
type KeySource func(token, key string) (crypto.Signer, error)

// Service is the certification authority at work. Only one instance can run.
type Service struct {
	register    *register.Register
	authorities map[string]*ca.Authority
	publicURL   string
	crlDir      string
	documents   ca.TestDocuments
	log         *slog.Logger
	now         func() time.Time
	options     Options

	// publishing: a CRL is published before the next one of any CA is signed, so
	// an older one never replaces a later one.
	publishing sync.Mutex
}

// Options of the access certificates. Only those of the Ohvea environment use
// them: the certificates of EUDIStack do not change.
type Options struct {
	Registrar *registrar.Client // nil: a certificate cannot name a service
	Log       *ctlog.Log        // nil: the certificates have no proof of a log
}

// New takes the issuing CAs of the register. All of them must have their key:
// a CA without it could not renew its CRL. documents are the ones that a person can
// have.
func New(ctx context.Context, store *register.Register, keys KeySource, publicURL, crlDir string, documents ca.TestDocuments, options Options, log *slog.Logger) (*Service, error) {
	s := &Service{
		register: store, authorities: map[string]*ca.Authority{},
		publicURL: publicURL, crlDir: crlDir, documents: documents, options: options, log: log, now: time.Now,
	}
	list, err := store.Authorities(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if a.Root {
			continue
		}
		profiles := profilesOf(a.ID)
		if profiles == nil {
			return nil, fmt.Errorf("%s: the service does not know what it issues", a.ID)
		}
		provider, name := path.Split(a.ID)
		key, err := keys(path.Clean(provider), name)
		if err != nil {
			return nil, fmt.Errorf("key of %s: %w", a.ID, err)
		}
		if s.authorities[a.ID], err = ca.New(a.Certificate, key, s.URL(a.ID), profiles...); err != nil {
			return nil, fmt.Errorf("%s: %w", a.ID, err)
		}
	}
	if len(s.authorities) == 0 {
		return nil, errors.New("the register has no issuing CA: import it first")
	}
	return s, nil
}

// URL where the CA is published, without the extension (.crt or .crl).
func (s *Service) URL(authority string) string { return s.publicURL + "/" + authority }

// Profiles that the CA issues; none for a root.
func (s *Service) Profiles(authority string) []ca.Profile { return profilesOf(authority) }

// TestDocuments that a person's certificate can have.
func (s *Service) TestDocuments() ca.TestDocuments { return s.documents }

// Request of a certificate that an administrator has approved. Person is for
// the two profiles of a person, Legal for the others, and Contact for access.
type Request struct {
	Profile     ca.Profile
	Environment ca.Environment
	Holder      string // who has the key; the service sets it for a person
	CSR         []byte // DER
	Person      *ca.Person
	Legal       *ca.Legal
	Contact     *ca.Contact
}

func invalid(text string) error { return fmt.Errorf("%w: %s", ca.ErrInvalid, text) }

// Issue a certificate and register it. The profile and the environment choose
// the CA.
func (s *Service) Issue(ctx context.Context, admin string, r Request) (register.Entry, error) {
	id, certificate, err := s.sign(ctx, &r)
	if err != nil {
		return register.Entry{}, err
	}
	hash := sha256.Sum256(r.CSR)
	entry := register.Entry{
		Authority: id, Profile: r.Profile, Holder: r.Holder, ApprovedBy: admin, CSRSHA256: hash[:], Certificate: certificate,
	}
	if err := s.register.Record(ctx, entry); err != nil {
		return register.Entry{}, err
	}
	audit.CertificateIssued(ctx, admin, id, register.Serial(certificate.SerialNumber), r.Profile, hash[:])
	return entry, nil
}

func (s *Service) sign(ctx context.Context, r *Request) (string, *x509.Certificate, error) {
	if err := r.check(); err != nil {
		return "", nil, err
	}
	var id string
	switch r.Profile {
	case ca.ProfilePerson, ca.ProfilePersonCorporate:
		id = personsCA
		r.Holder = p12Holder
	case ca.ProfileSeal, ca.ProfileWallet:
		id = sealsCA
	case ca.ProfileAccess:
		id = accessCA + string(r.Environment)
	}
	authority, ok := s.authorities[id]
	if !ok {
		return "", nil, invalid("no CA issues this profile in this environment")
	}
	if r.Legal != nil {
		if err := s.documents.CheckLegal(r.Holder, *r.Legal); err != nil {
			return "", nil, err
		}
	}
	var certificate *x509.Certificate
	var err error
	switch r.Profile {
	case ca.ProfilePerson, ca.ProfilePersonCorporate:
		if err := s.documents.Check(*r.Person); err != nil {
			return "", nil, err
		}
		certificate, err = authority.IssuePerson(r.CSR, *r.Person)
	case ca.ProfileSeal:
		certificate, err = authority.IssueSeal(r.CSR, r.Holder, r.Environment, *r.Legal)
	case ca.ProfileWallet:
		certificate, err = authority.IssueWallet(r.CSR, r.Holder, r.Environment, *r.Legal)
	case ca.ProfileAccess:
		if err := s.checkRegistered(ctx, r); err != nil {
			return "", nil, err
		}
		certificate, err = authority.IssueAccess(r.CSR, r.Holder, *r.Legal, *r.Contact, s.timestamp(ctx, r.Environment))
	}
	return id, certificate, err
}

// check that the request has what its profile needs, and nothing that would be
// ignored.
func (r *Request) check() error {
	switch r.Profile {
	case ca.ProfilePerson, ca.ProfilePersonCorporate:
		if r.Person == nil || r.Legal != nil || r.Contact != nil || r.Holder != "" || r.Environment != "" {
			return invalid("a person's certificate takes only person")
		}
		if (r.Person.Entity != nil) != (r.Profile == ca.ProfilePersonCorporate) {
			return invalid("the profile person_corporate, and only it, takes an entity")
		}
	case ca.ProfileSeal, ca.ProfileWallet:
		if r.Legal == nil || r.Person != nil || r.Contact != nil {
			return invalid("this profile takes legal, without person or contact")
		}
	case ca.ProfileAccess:
		if r.Legal == nil || r.Contact == nil || r.Person != nil || r.Environment == "" {
			return invalid("an access certificate takes an environment, legal and contact")
		}
	default:
		return invalid("unknown profile")
	}
	return nil
}

// Chain of a certificate: its issuing CA and the root; nothing if the PKI did
// not issue it.
func (s *Service) Chain(ctx context.Context, e register.Entry) ([]*x509.Certificate, error) {
	list, err := s.register.Authorities(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*x509.Certificate, len(list))
	for _, a := range list {
		byID[a.ID] = a.Certificate
	}
	var chain []*x509.Certificate
	for _, id := range []string{e.Authority, path.Dir(e.Authority) + "/root"} {
		c := byID[id]
		if c != nil && !c.Equal(e.Certificate) && (len(chain) == 0 || !c.Equal(chain[0])) {
			chain = append(chain, c)
		}
	}
	return chain, nil
}

// Revoke a certificate and publish its CA's new CRL. The revocation stays even
// if the CRL fails: published is false then, and Run tries again.
func (s *Service) Revoke(ctx context.Context, admin string, id []byte, reason ca.Reason) (entry register.Entry, published bool, err error) {
	entry, err = s.register.Revoke(ctx, id, reason, admin)
	if err != nil {
		return entry, false, err
	}
	// The administrator may leave: what follows is done all the same.
	ctx = context.WithoutCancel(ctx)
	audit.CertificateRevoked(ctx, admin, entry.Authority, register.Serial(entry.Certificate.SerialNumber), reason)
	s.publishing.Lock()
	defer s.publishing.Unlock()
	if err := s.renew(ctx, entry.Authority); err != nil {
		s.failed(ctx, entry.Authority, err)
		return entry, false, nil
	}
	return entry, true, nil
}

// renew issues a CA's next CRL and publishes it.
func (s *Service) renew(ctx context.Context, id string) error {
	crl, err := s.register.IssueCRL(ctx, id, s.authorities[id].CRL)
	if err != nil {
		audit.Count(ctx, "crl.issue", "error", "internal")
		return err
	}
	audit.CRLIssued(ctx, id, crl.Number, len(crl.RevokedCertificateEntries))
	audit.Count(ctx, "crl.issue", "success", "")
	return s.publish(id, crl.Raw)
}

// publish writes the CRL whole or not at all: a validator can read it at any time.
func (s *Service) publish(id string, der []byte) error {
	return s.write(filepath.FromSlash(id)+".crl", der)
}

func (s *Service) write(name string, content []byte) error {
	file := filepath.Join(s.crlDir, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // Public by design.
		return fmt.Errorf("publish %s: %w", name, err)
	}
	temporary := file + ".new"
	if err := os.WriteFile(temporary, content, 0o644); err != nil { //nolint:gosec // Public by design.
		return fmt.Errorf("publish %s: %w", name, err)
	}
	if err := os.Rename(temporary, file); err != nil {
		return fmt.Errorf("publish %s: %w", name, err)
	}
	return nil
}

// Refresh issues the CRLs that are 24 hours old or lack a revocation, and
// publishes again those whose file is not the register's.
func (s *Service) Refresh(ctx context.Context) error {
	s.publishing.Lock()
	defer s.publishing.Unlock()
	list, err := s.register.Authorities(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range list {
		if _, ours := s.authorities[a.ID]; !ours {
			continue
		}
		if s.due(a) {
			err = s.renew(ctx, a.ID)
		} else {
			err = s.restore(a)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) due(a register.Authority) bool {
	return !s.now().Before(a.CRL.ThisUpdate.Add(crlEvery)) || a.Revoked != len(a.CRL.RevokedCertificateEntries)
}

func (s *Service) restore(a register.Authority) error {
	published, err := os.ReadFile(filepath.Join(s.crlDir, filepath.FromSlash(a.ID)+".crl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read the published CRL: %w", err)
	}
	if bytes.Equal(published, a.CRL.Raw) {
		return nil
	}
	return s.publish(a.ID, a.CRL.Raw)
}

// Run keeps the CRLs and the log fresh, and follows the register, until the
// context ends.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	for {
		s.scheduled(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// scheduled is one run, and one trace (OBS-11).
func (s *Service) scheduled(ctx context.Context) {
	ctx, span := otel.Tracer("fikua-ca/service").Start(ctx, "crl.refresh")
	defer span.End()
	if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
		span.SetStatus(codes.Error, "crl_failed")
		s.failed(ctx, "", err)
	}
	s.followRegister(ctx)
	if err := s.publishLog(ctx); err != nil && ctx.Err() == nil {
		span.SetStatus(codes.Error, "log_failed")
		s.log.ErrorContext(ctx, "transparency log not published", "error.type", "log_failed", "error.message", err.Error())
	}
}

func (s *Service) failed(ctx context.Context, authority string, err error) {
	s.log.ErrorContext(ctx, "CRL not issued or not published", "ca", authority, "error.type", "crl_failed", "error.message", err.Error())
}

// Health: an error if the register does not answer; fresh is false if a CRL has
// missed its renewal.
func (s *Service) Health(ctx context.Context) (fresh bool, err error) {
	list, err := s.register.Authorities(ctx)
	if err != nil {
		return false, err
	}
	for _, a := range list {
		if !a.Root && s.now().After(a.CRL.ThisUpdate.Add(crlLate)) {
			return false, nil
		}
	}
	return true, nil
}
