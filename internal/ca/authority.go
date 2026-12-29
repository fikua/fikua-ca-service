// Package ca is the certification authority: it issues the certificates of
// fikua-docs ADR 0022, section 3, from a CSR, and the CRLs of its issuing CAs.
// It keeps no state: the register does.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

const (
	leafValidity = 730 * 24 * time.Hour
	// CRLValidity: a CRL is valid 7 days and issued again every 24 hours (ADR 0024, section 5).
	CRLValidity = 7 * 24 * time.Hour
	serialBits  = 159 // positive, and 20 bytes at most (RFC 5280, 4.1.2.2)
)

// Authority is one issuing CA: its certificate and its key, which signs in the token.
type Authority struct {
	certificate *x509.Certificate
	key         crypto.Signer
	baseURL     string
	profiles    []Profile
	now         func() time.Time
}

// New checks that the key is the certificate's and that the certificate is of a
// CA that can sign certificates and CRLs. baseURL is where its certificate and
// CRL are published, without the extension.
func New(certificate *x509.Certificate, key crypto.Signer, baseURL string, profiles ...Profile) (*Authority, error) {
	public, ok := key.Public().(*ecdsa.PublicKey)
	if !ok || !public.Equal(certificate.PublicKey) {
		return nil, errors.New("the key is not the CA certificate's")
	}
	const usage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if !certificate.IsCA || certificate.KeyUsage&usage != usage || len(certificate.SubjectKeyId) == 0 {
		return nil, errors.New("the certificate is not of an issuing CA")
	}
	return &Authority{certificate: certificate, key: key, baseURL: baseURL, profiles: profiles, now: time.Now}, nil
}

// Certificate of the CA.
func (a *Authority) Certificate() *x509.Certificate { return a.certificate }

// IssuePerson issues to a test person, corporate if it has an entity.
func (a *Authority) IssuePerson(csr []byte, p Person) (*x509.Certificate, error) {
	subject, err := p.subject()
	if err != nil {
		return nil, err
	}
	profile := ProfilePerson
	if p.Entity != nil {
		profile = ProfilePersonCorporate
	}
	return a.issue(profile, csr, subject, nil, nil)
}

// IssueSeal issues an electronic seal. With an environment, the common name
// gets it, and the holder must name it.
func (a *Authority) IssueSeal(csr []byte, holder string, env Environment, l Legal) (*x509.Certificate, error) {
	return a.issueLegal(ProfileSeal, csr, holder, env, l)
}

// IssueWallet issues to a wallet provider, with the rules of IssueSeal.
func (a *Authority) IssueWallet(csr []byte, holder string, env Environment, l Legal) (*x509.Certificate, error) {
	return a.issueLegal(ProfileWallet, csr, holder, env, l)
}

func (a *Authority) issueLegal(profile Profile, csr []byte, holder string, env Environment, l Legal) (*x509.Certificate, error) {
	if err := checkHolder(holder); err != nil {
		return nil, err
	}
	if env != "" {
		commonName, err := forEnvironment(l.Name, holder, env)
		if err != nil {
			return nil, err
		}
		l.Name = commonName
	}
	subject, err := l.subject()
	if err != nil {
		return nil, err
	}
	return a.issue(profile, csr, subject, nil, nil)
}

// Timestamp puts a certificate that is about to be signed (its TBS) in the
// transparency log, and gives the extension with the proof.
type Timestamp func(tbs []byte, issuer *x509.Certificate) (pkix.Extension, error)

// IssueAccess issues a wallet-relying party access certificate. The environment
// is the CA's: each one has its own. With a nil timestamp it has no proof of a log.
func (a *Authority) IssueAccess(csr []byte, holder string, l Legal, c Contact, timestamp Timestamp) (*x509.Certificate, error) {
	if err := checkHolder(holder); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	subject, err := l.subject()
	if err != nil {
		return nil, err
	}
	return a.issue(ProfileAccess, csr, subject, &c, timestamp)
}

// issue signs a certificate. The CSR only gives the key: its subject and its
// requested extensions are ignored.
func (a *Authority) issue(profile Profile, csr, subject []byte, contact *Contact, timestamp Timestamp) (*x509.Certificate, error) {
	if !slices.Contains(a.profiles, profile) {
		return nil, invalid("%s does not issue the profile %s", a.certificate.Subject.CommonName, profile)
	}
	key, err := requestedKey(csr)
	if err != nil {
		return nil, err
	}
	if key.Equal(a.certificate.PublicKey) {
		return nil, invalid("the CSR's key is the CA's")
	}
	list, err := extensions(profile, key, a.certificate, a.baseURL, contact)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	// One second back: the CRL that follows must be later than the certificate,
	// or a validator takes it as no evidence (EU DSS does).
	from := a.now().UTC().Truncate(time.Second).Add(-time.Second)
	to := from.Add(leafValidity)
	if to.After(a.certificate.NotAfter) {
		return nil, fmt.Errorf("%s expires before the certificate would", a.certificate.Subject.CommonName)
	}
	template := &x509.Certificate{
		SerialNumber:    serial,
		RawSubject:      subject,
		NotBefore:       from,
		NotAfter:        to,
		ExtraExtensions: list,
	}
	if timestamp != nil {
		tbs, err := a.unsigned(template, key)
		if err != nil {
			return nil, err
		}
		proof, err := timestamp(tbs, a.certificate)
		if err != nil {
			return nil, fmt.Errorf("log the certificate: %w", err)
		}
		template.ExtraExtensions = append(template.ExtraExtensions, proof)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, key, a.key)
	if err != nil {
		return nil, fmt.Errorf("sign the certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// unsigned is the TBS of the certificate. A throw-away key signs it, so the CA
// never signs a certificate without its proof.
func (a *Authority) unsigned(template *x509.Certificate, key *ecdsa.PublicKey) ([]byte, error) {
	temporary, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("prepare the certificate: %w", err)
	}
	issuer := *a.certificate
	issuer.PublicKey = &temporary.PublicKey
	der, err := x509.CreateCertificate(rand.Reader, template, &issuer, key, temporary)
	if err != nil {
		return nil, fmt.Errorf("prepare the certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("prepare the certificate: %w", err)
	}
	return certificate.RawTBSCertificate, nil
}

// requestedKey is the public key of a DER CSR, after its proof of possession.
func requestedKey(der []byte) (*ecdsa.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, invalid("the CSR cannot be read")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, invalid("the CSR's signature does not verify")
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, invalid("the CSR's key must be EC P-256")
	}
	return key, nil
}

func newSerial() (*big.Int, error) {
	for {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
		if err != nil {
			return nil, fmt.Errorf("serial number: %w", err)
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}

// Reason of a revocation (RFC 5280, 5.3.1): those a leaf of this PKI can have.
type Reason string

var reasonCodes = map[Reason]int{
	"unspecified":          0,
	"keyCompromise":        1,
	"affiliationChanged":   3,
	"superseded":           4,
	"cessationOfOperation": 5,
	"privilegeWithdrawn":   9,
}

// Check fails for a reason that this PKI does not use.
func (r Reason) Check() error {
	if _, ok := reasonCodes[r]; !ok {
		return invalid("unknown revocation reason %q", r)
	}
	return nil
}

// Revoked is one entry of a CRL.
type Revoked struct {
	Serial *big.Int
	At     time.Time
	Reason Reason
}

// CRL issues the CA's CRL. number must be greater than the last one's.
func (a *Authority) CRL(number *big.Int, revoked []Revoked) (*x509.RevocationList, error) {
	if number == nil || number.Sign() <= 0 {
		return nil, errors.New("the CRL number must be positive")
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		if err := r.Reason.Check(); err != nil {
			return nil, err
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: r.Serial, RevocationTime: r.At.UTC().Truncate(time.Second), ReasonCode: reasonCodes[r.Reason],
		})
	}
	// The same register gives the same list, whatever its order.
	slices.SortFunc(entries, func(x, y x509.RevocationListEntry) int {
		return x.SerialNumber.Cmp(y.SerialNumber)
	})
	now := a.now().UTC().Truncate(time.Second)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries,
		Number:                    number,
		ThisUpdate:                now,
		NextUpdate:                now.Add(CRLValidity),
	}, a.certificate, a.key)
	if err != nil {
		return nil, fmt.Errorf("sign the CRL: %w", err)
	}
	return x509.ParseRevocationList(der)
}
