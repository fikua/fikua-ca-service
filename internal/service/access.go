package service

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/ctlog"
	"github.com/fikua/fikua-ca-service/internal/register"
	"github.com/fikua/fikua-ca-service/internal/registrar"
)

const (
	// loggedEnvironment is the only one whose certificates go to the log.
	loggedEnvironment = ca.Environment("ohvea")
	// registrarID is who approves a revocation that follows the register.
	registrarID = "registrar"
	// LogToken and LogKey are where the key of the log is: not the key of a CA.
	LogToken = "sandbox-access"
	LogKey   = "transparency-log"
	// LogFile is published next to the CRLs.
	LogFile = "transparency-log.json"
)

// checkRegistered compares the certificate with the entry of the service in the
// register: the names must be the same (ARF 3.0, Reg_31 to Reg_34; TS 119 411-8,
// GEN-6.6.1-10), and the service must be active.
func (s *Service) checkRegistered(ctx context.Context, r *Request) error {
	address := r.Contact.Service
	if address == "" {
		return nil
	}
	if s.options.Registrar == nil {
		return invalid("this CA has no register: the certificate cannot name a service")
	}
	service, err := s.options.Registrar.Service(ctx, address)
	switch {
	case errors.Is(err, registrar.ErrAddress), errors.Is(err, registrar.ErrNotFound):
		return invalid(err.Error())
	case err != nil:
		return err
	case service.Status != registrar.Active:
		return invalid("the service is not active in the register")
	case service.EntityID != r.Legal.Entity.ID || service.LegalName != r.Legal.Entity.Name:
		return invalid("the entity is not the one of the register")
	case service.TradeName != r.Legal.Name:
		return invalid("the common name is not the trade name of the service in the register")
	}
	return nil
}

// timestamp logs a certificate before the CA signs it. Nil: this environment has no log.
func (s *Service) timestamp(ctx context.Context, env ca.Environment) ca.Timestamp {
	if s.options.Log == nil || env != loggedEnvironment {
		return nil
	}
	return func(tbs []byte, issuer *x509.Certificate) (pkix.Extension, error) {
		entry := ctlog.NewEntry(tbs, issuer, s.now())
		if err := s.register.Log(ctx, entry); err != nil {
			return pkix.Extension{}, err
		}
		return s.options.Log.Extension(entry)
	}
}

// followRegister revokes the access certificates of a service that the register
// suspended or revoked (TS 119 411-8, REV-6.2.4; Reg_13). A register that does not
// answer, or that has lost the service, revokes nothing: a person looks at it.
func (s *Service) followRegister(ctx context.Context) {
	if s.options.Registrar == nil {
		return
	}
	entries, err := s.register.Entries(ctx)
	if err != nil {
		s.log.ErrorContext(ctx, "register of certificates not read", "error.type", "database", "error.message", err.Error())
		return
	}
	known := map[string]error{}
	status := map[string]string{}
	for _, e := range entries {
		address := s.serviceOf(e)
		if address == "" || e.Status(s.now()) != register.Valid {
			continue
		}
		if _, asked := known[address]; !asked {
			service, err := s.options.Registrar.Service(ctx, address)
			known[address], status[address] = err, service.Status
			if err != nil && ctx.Err() == nil {
				s.log.WarnContext(ctx, "service not read in the national register", "error.type", "registrar_failed", "error.message", err.Error())
			}
		}
		if status[address] != registrar.Suspended && status[address] != registrar.Revoked {
			continue
		}
		if _, _, err := s.Revoke(ctx, registrarID, e.ID(), "privilegeWithdrawn"); err != nil && !errors.Is(err, register.ErrRevoked) {
			s.log.ErrorContext(ctx, "certificate not revoked", "ca", e.Authority, "error.type", "database", "error.message", err.Error())
		}
	}
}

// serviceOf is the address of the register in an access certificate.
func (s *Service) serviceOf(e register.Entry) string {
	if e.Profile != ca.ProfileAccess || e.Authority == "" {
		return ""
	}
	for _, uri := range e.Certificate.URIs {
		if _, err := s.options.Registrar.EntityOf(uri.String()); err == nil {
			return uri.String()
		}
	}
	return ""
}

type publishedLog struct {
	Description string           `json:"description"`
	Key         []byte           `json:"key"` // SPKI
	TreeSize    int              `json:"tree_size"`
	Timestamp   int64            `json:"timestamp"` // milliseconds, as in the signature
	RootHash    string           `json:"sha256_root_hash"`
	Signature   []byte           `json:"tree_head_signature"`
	Entries     []publishedEntry `json:"entries"`
}

type publishedEntry struct {
	Timestamp     int64  `json:"timestamp"`
	IssuerKeyHash string `json:"issuer_key_hash"`
	TBS           []byte `json:"tbs_certificate"`
	Certificate   string `json:"certificate_sha256,omitempty"` // empty: it was logged and not issued
}

// publishLog writes the whole log, and compares it with the register: every
// access certificate with a proof must be in it (CT_03).
func (s *Service) publishLog(ctx context.Context) error {
	if s.options.Log == nil {
		return nil
	}
	entries, err := s.register.LogEntries(ctx)
	if err != nil {
		return err
	}
	certificates, err := s.register.Entries(ctx)
	if err != nil {
		return err
	}
	issued := map[string]string{}
	for _, e := range certificates {
		if serial, logged := loggedSerial(e.Certificate); logged {
			issued[serial] = hex.EncodeToString(e.ID())
		}
	}
	head, err := s.options.Log.Head(entries, s.now())
	if err != nil {
		return err
	}
	out := publishedLog{
		Description: "Transparency log of the access certificates of Fikua Ohvea (test). Structures of RFC 6962.",
		Key:         s.options.Log.PublicKey(), TreeSize: head.Size, Timestamp: head.Timestamp.UnixMilli(),
		RootHash: hex.EncodeToString(head.Root[:]), Signature: head.Signature, Entries: make([]publishedEntry, len(entries)),
	}
	for i, e := range entries {
		serial := tbsSerial(e.TBS)
		out.Entries[i] = publishedEntry{
			Timestamp: e.Timestamp.UnixMilli(), IssuerKeyHash: hex.EncodeToString(e.IssuerKeyHash[:]), TBS: e.TBS, Certificate: issued[serial],
		}
		delete(issued, serial)
	}
	for _, id := range issued {
		s.log.ErrorContext(ctx, "certificate with a proof and out of the log", "certificate.id", id, "error.type", "not_logged")
	}
	content, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return s.write(LogFile, content)
}

// loggedSerial is the serial number of a certificate that has a proof of a log.
func loggedSerial(c *x509.Certificate) (string, bool) {
	for _, extension := range c.Extensions {
		if extension.Id.Equal(ctlog.OID) {
			return c.SerialNumber.String(), true
		}
	}
	return "", false
}

// tbsSerial reads the serial number of a TBS (RFC 5280, 4.1): what follows the version.
func tbsSerial(der []byte) string {
	var tbs, version asn1.RawValue
	if _, err := asn1.Unmarshal(der, &tbs); err != nil {
		return ""
	}
	rest, err := asn1.Unmarshal(tbs.Bytes, &version)
	if err != nil {
		return ""
	}
	var serial *big.Int
	if _, err := asn1.Unmarshal(rest, &serial); err != nil {
		return ""
	}
	return serial.String()
}
