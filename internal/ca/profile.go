package ca

import (
	"crypto/ecdsa"
	"crypto/sha1" //nolint:gosec // The key identifier of RFC 5280, 4.2.1.2, not a security function.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// Profile is one of the certificate profiles of fikua-docs ADR 0022, section 3.
type Profile string

const (
	// ProfilePerson: natural person, EN 319 412-2 and -5, policy QCP-n.
	ProfilePerson Profile = "person"
	// ProfilePersonCorporate: a person linked to an entity, with the policy of a
	// real QTSP's corporate certificate, to test signing in with one.
	ProfilePersonCorporate Profile = "person_corporate"
	// ProfileSeal: electronic seal, EN 319 412-3 and -5, policy QCP-l.
	ProfileSeal Profile = "seal"
	// ProfileWallet: wallet provider, which signs attestations to its own units.
	ProfileWallet Profile = "wallet"
	// ProfileAccess: wallet-relying party access certificate, TS 119 411-8.
	ProfileAccess Profile = "access"
)

const (
	cpsURL          = "https://pki.fikua.com/cps"
	pdsURL          = "https://pki.fikua.com/pds/en.pdf"
	corporateCPS    = "http://www.firmaprofesional.com/cps"
	corporateNotice = "Éste es un Certificado Corporativo de Persona Física cualificado para su uso sin DCCF. " +
		"Dirección del prestador de servicios de confianza: Paseo de la Bonanova, 47. 08017 Barcelona"
)

type profile struct {
	usage     x509.KeyUsage
	client    bool // extendedKeyUsage clientAuth and emailProtection
	policy    asn1.ObjectIdentifier
	cps       string
	notice    string
	statement asn1.ObjectIdentifier // type of the QCStatements; nil, none
}

var (
	qcSign = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 1}
	qcSeal = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, 2}
)

// KeyUsageContentCommitment is nonRepudiation.
var profiles = map[Profile]profile{
	ProfilePerson: {
		usage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, client: true,
		policy: asn1.ObjectIdentifier{0, 4, 0, 194112, 1, 0}, cps: cpsURL, statement: qcSign,
	},
	ProfilePersonCorporate: {
		usage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, client: true,
		policy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 13177, 10, 1, 2, 2}, cps: corporateCPS,
		notice: corporateNotice, statement: qcSign,
	},
	ProfileSeal: {
		usage:  x509.KeyUsageContentCommitment,
		policy: asn1.ObjectIdentifier{0, 4, 0, 194112, 1, 1}, cps: cpsURL, statement: qcSeal,
	},
	ProfileWallet: {
		usage:  x509.KeyUsageDigitalSignature,
		policy: asn1.ObjectIdentifier{0, 4, 0, 2042, 1, 1}, cps: cpsURL,
	},
	ProfileAccess: {
		usage:  x509.KeyUsageDigitalSignature,
		policy: asn1.ObjectIdentifier{0, 4, 0, 194118, 1, 2}, cps: cpsURL,
	},
}

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidPolicies         = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidSAN              = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidCRLPoints        = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidAuthorityInfo    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidQCStatements     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}

	oidClientAuth      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidEmailProtection = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	oidCPS             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}
	oidUserNotice      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 2}
	oidCAIssuers       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}

	oidQCCompliance = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidQCPDS        = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 5}
	oidQCType       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
)

// Tags of GeneralName (RFC 5280, 4.2.1.6).
const (
	nameEmail = 1
	nameDNS   = 2
	nameURI   = 6
)

func generalName(tag int, value string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, Bytes: []byte(value)}
}

func ia5(s string) asn1.RawValue { return asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(s)} }

// extensionList collects extensions in order, with the first error.
type extensionList struct {
	list []pkix.Extension
	err  error
}

func (e *extensionList) add(oid asn1.ObjectIdentifier, critical bool, value any) {
	if e.err != nil {
		return
	}
	der, err := asn1.Marshal(value)
	if err != nil {
		e.err = fmt.Errorf("extension %s: %w", oid, err)
		return
	}
	e.list = append(e.list, pkix.Extension{Id: oid, Critical: critical, Value: der})
}

// extensions are all those of a leaf, in the order of pki/openssl.cnf. baseURL
// is the issuing CA's: <baseURL>.crl and <baseURL>.crt.
func extensions(p Profile, key *ecdsa.PublicKey, issuer *x509.Certificate, baseURL string, contact *Contact) ([]pkix.Extension, error) {
	def, ok := profiles[p]
	if !ok {
		return nil, invalid("unknown profile %q", p)
	}
	keyID, err := subjectKeyID(key)
	if err != nil {
		return nil, err
	}
	var e extensionList
	e.add(oidBasicConstraints, true, struct{}{})
	e.add(oidKeyUsage, true, usageBits(def.usage))
	if def.client {
		e.add(oidExtKeyUsage, false, []asn1.ObjectIdentifier{oidClientAuth, oidEmailProtection})
	}
	e.add(oidSubjectKeyID, false, keyID)
	e.add(oidAuthorityKeyID, false, struct {
		ID []byte `asn1:"tag:0"`
	}{issuer.SubjectKeyId})
	e.add(oidPolicies, false, policies(def))
	if contact != nil {
		e.add(oidSAN, false, subjectAltName(*contact))
	}
	e.add(oidCRLPoints, false, crlPoint(baseURL+".crl"))
	e.add(oidAuthorityInfo, false, []struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}{{oidCAIssuers, generalName(nameURI, baseURL+".crt")}})
	if def.statement != nil {
		e.add(oidQCStatements, false, qcStatements(def.statement))
	}
	return e.list, e.err
}

// subjectKeyID is the SHA-1 of the public key (RFC 5280, 4.2.1.2, method 1).
func subjectKeyID(key *ecdsa.PublicKey) ([]byte, error) {
	public, err := key.ECDH()
	if err != nil {
		return nil, invalid("the CSR's key is not valid")
	}
	id := sha1.Sum(public.Bytes()) //nolint:gosec // As above.
	return id[:], nil
}

// usageBits: bit 0 is digitalSignature and bit 1 nonRepudiation; DER drops the
// trailing zeros.
func usageBits(usage x509.KeyUsage) asn1.BitString {
	var b byte
	length := 0
	if usage&x509.KeyUsageDigitalSignature != 0 {
		b |= 0x80
		length = 1
	}
	if usage&x509.KeyUsageContentCommitment != 0 {
		b |= 0x40
		length = 2
	}
	return asn1.BitString{Bytes: []byte{b}, BitLength: length}
}

type policyQualifier struct {
	ID        asn1.ObjectIdentifier
	Qualifier any
}

type policyInformation struct {
	ID         asn1.ObjectIdentifier
	Qualifiers []policyQualifier
}

func policies(def profile) []policyInformation {
	qualifiers := []policyQualifier{{oidCPS, ia5(def.cps)}}
	if def.notice != "" {
		qualifiers = append(qualifiers, policyQualifier{oidUserNotice, struct {
			Text asn1.RawValue
		}{asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(def.notice)}}})
	}
	return []policyInformation{{def.policy, qualifiers}}
}

func subjectAltName(c Contact) []asn1.RawValue {
	names := []asn1.RawValue{generalName(nameDNS, c.Host)}
	for _, uri := range c.URIs {
		names = append(names, generalName(nameURI, uri))
	}
	for _, email := range c.Emails {
		names = append(names, generalName(nameEmail, email))
	}
	if c.Service != "" {
		names = append(names, generalName(nameURI, c.Service))
	}
	return names
}

func crlPoint(url string) any {
	type pointName struct {
		Full []asn1.RawValue `asn1:"tag:0"`
	}
	type point struct {
		Name pointName `asn1:"tag:0"`
	}
	return []point{{pointName{[]asn1.RawValue{generalName(nameURI, url)}}}}
}

// qcStatements: compliance, type and PDS (EN 319 412-5).
func qcStatements(kind asn1.ObjectIdentifier) any {
	type location struct {
		URL      asn1.RawValue
		Language string `asn1:"printable"`
	}
	return struct {
		Compliance struct{ ID asn1.ObjectIdentifier }
		Type       struct {
			ID    asn1.ObjectIdentifier
			Types []asn1.ObjectIdentifier
		}
		PDS struct {
			ID        asn1.ObjectIdentifier
			Locations []location
		}
	}{
		Compliance: struct{ ID asn1.ObjectIdentifier }{oidQCCompliance},
		Type: struct {
			ID    asn1.ObjectIdentifier
			Types []asn1.ObjectIdentifier
		}{oidQCType, []asn1.ObjectIdentifier{kind}},
		PDS: struct {
			ID        asn1.ObjectIdentifier
			Locations []location
		}{oidQCPDS, []location{{ia5(pdsURL), "en"}}},
	}
}
