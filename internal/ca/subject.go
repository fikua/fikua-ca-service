package ca

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ErrInvalid wraps every refusal caused by the request's data.
var ErrInvalid = errors.New("invalid request")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Environment of EUDIStack (dev, stg, pro) or Fikua Ohvea. Each has its own
// access CA, so a certificate of one is not trusted in another.
type Environment string

var environments = []Environment{"dev", "stg", "pro", "ohvea"}

func (e Environment) check() error {
	for _, known := range environments {
		if e == known {
			return nil
		}
	}
	return invalid("environment: one of dev, stg, pro, ohvea")
}

// Entity is the organisation a certificate names.
type Entity struct {
	Name string
	ID   string // EN 319 412-1, 5.1.4: e.g. VATES-B00000000
}

// Person is a test natural person; with an Entity, one linked to it (corporate).
type Person struct {
	Given, Surname string
	NationalID     string // DNI or NIE; or
	Passport       string // number, with
	PassportFrom   string // the country that issued it
	Entity         *Entity
}

// Legal is a legal person: a seal, a wallet provider or an access certificate.
type Legal struct {
	Country string
	Entity  Entity
	Unit    string
	Name    string // common name
}

// Contact goes in the SAN of an access certificate (TS 119 411-8, GEN-6.6.1-07).
type Contact struct {
	Host   string
	URIs   []string
	Emails []string
	// Service is the address of the service in the national register: the
	// identifier of the service and the reference to the register (ARF 3.0,
	// Reg_33; CIR (EU) 2025/848, annex IV, 3(k)). TS 119 411-8 does not name a
	// field for them. Empty: the certificate does not have them.
	Service string
}

var (
	entityID    = regexp.MustCompile(`^(VAT|NTR|PSD|LEI)[A-Z]{2}-[A-Za-z0-9]+$`)
	country     = regexp.MustCompile(`^[A-Z]{2}$`)
	passport    = regexp.MustCompile(`^[A-Z0-9]{5,20}$`)
	nationalID  = regexp.MustCompile(`^([0-9]{8}|[XYZ][0-9]{7})[A-Z]$`)
	hostName    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)
	holder      = regexp.MustCompile(`^(fikua-sign|external):[A-Za-z0-9._-]+$`)
	environment = regexp.MustCompile(`(DEV|STG|PRO|OHVEA|\(TEST\))`)
)

// The attribute types of the subjects, in openssl.cnf's names.
var (
	oidCountry      = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidOrganization = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidUnit         = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidCommonName   = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSurname      = asn1.ObjectIdentifier{2, 5, 4, 4}
	oidSerialNumber = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidGivenName    = asn1.ObjectIdentifier{2, 5, 4, 42}
	oidEntityID     = asn1.ObjectIdentifier{2, 5, 4, 97}
)

type attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// name builds a DER Name, one attribute per RDN and in this order. pkix.Name
// orders the attributes its own way, so it is not used.
type name struct {
	rdns []asn1.RawValue
	err  error
}

// add appends an attribute; an empty value is left out. C and serialNumber are
// PrintableString (RFC 5280, appendix A), the others UTF8String.
func (n *name) add(oid asn1.ObjectIdentifier, value string, limit int) {
	if value == "" || n.err != nil {
		return
	}
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit ||
		strings.TrimSpace(value) != value || strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		n.err = invalid("a value of the subject is not valid or has more than %d characters", limit)
		return
	}
	tag := asn1.TagUTF8String
	if oid.Equal(oidCountry) || oid.Equal(oidSerialNumber) {
		tag = asn1.TagPrintableString
	}
	der, err := asn1.MarshalWithParams([]attribute{{oid, asn1.RawValue{Tag: tag, Bytes: []byte(value)}}}, "set")
	if err != nil {
		n.err = err
		return
	}
	n.rdns = append(n.rdns, asn1.RawValue{FullBytes: der})
}

func (n *name) der() ([]byte, error) {
	if n.err != nil {
		return nil, n.err
	}
	return asn1.Marshal(n.rdns)
}

// Upper bounds of RFC 5280, appendix A.
const (
	boundName   = 64
	boundPerson = 64
	boundOrgID  = 64
	boundSerial = 64
)

func (e Entity) check() error {
	if e.Name == "" {
		return invalid("the entity's name is missing")
	}
	if !entityID.MatchString(e.ID) {
		return invalid("the entity's identifier: e.g. VATES-B00000000 (EN 319 412-1, 5.1.4)")
	}
	return nil
}

func (p Person) subject() ([]byte, error) {
	if p.Given == "" || p.Surname == "" {
		return nil, invalid("the given name and the surname are required")
	}
	serialNumber, err := p.serialNumber()
	if err != nil {
		return nil, err
	}
	var n name
	n.add(oidCountry, "ES", 2)
	if p.Entity != nil {
		if err := p.Entity.check(); err != nil {
			return nil, err
		}
		n.add(oidOrganization, p.Entity.Name, boundName)
		n.add(oidEntityID, p.Entity.ID, boundOrgID)
	}
	n.add(oidGivenName, p.Given, boundPerson)
	n.add(oidSurname, p.Surname, boundPerson)
	n.add(oidSerialNumber, serialNumber, boundSerial)
	n.add(oidCommonName, p.Given+" "+p.Surname, boundName)
	return n.der()
}

// serialNumber as EN 319 412-1, 5.1.3: type, country, '-' and number.
func (p Person) serialNumber() (string, error) {
	switch {
	case p.NationalID != "" && p.Passport == "" && p.PassportFrom == "":
		if !validNationalID(p.NationalID) {
			return "", invalid("the DNI or NIE is not valid: check its letter")
		}
		return "IDCES-" + p.NationalID, nil
	case p.NationalID == "" && p.Passport != "":
		if !country.MatchString(p.PassportFrom) || !passport.MatchString(p.Passport) {
			return "", invalid("the passport: a country (two letters) and a number (5 to 20 letters or digits)")
		}
		return "PAS" + p.PassportFrom + "-" + p.Passport, nil
	default:
		return "", invalid("one of a DNI/NIE or a passport")
	}
}

// validNationalID checks the format and the control letter of a DNI or NIE.
func validNationalID(id string) bool {
	if !nationalID.MatchString(id) {
		return false
	}
	return controlLetter(id[:len(id)-1]) == id[len(id)-1]
}

// controlLetter of the 8 digits of a DNI, or of a letter and 7 digits: a NIE,
// or a NIF that starts with K, L or M, whose first letter does not count.
func controlLetter(digits string) byte {
	switch first := digits[0]; first {
	case 'X', 'Y', 'Z':
		digits = string('0'+first-'X') + digits[1:]
	case 'K', 'L', 'M':
		digits = digits[1:]
	}
	number := 0
	for _, d := range digits {
		number = number*10 + int(d-'0')
	}
	return "TRWAGMYFPDXBNJZSQVHLCKE"[number%23]
}

func (l Legal) subject() ([]byte, error) {
	if !country.MatchString(l.Country) {
		return nil, invalid("the country: two letters")
	}
	if err := l.Entity.check(); err != nil {
		return nil, err
	}
	if l.Name == "" {
		return nil, invalid("the common name is required")
	}
	var n name
	n.add(oidCountry, l.Country, 2)
	n.add(oidOrganization, l.Entity.Name, boundName)
	n.add(oidEntityID, l.Entity.ID, boundOrgID)
	n.add(oidUnit, l.Unit, boundName)
	n.add(oidCommonName, l.Name, boundName)
	return n.der()
}

func (c Contact) check() error {
	if len(c.Host) > 253 || !hostName.MatchString(c.Host) {
		return invalid("the service's host name is not valid")
	}
	if len(c.URIs)+len(c.Emails) == 0 {
		return invalid("a contact is required: a URI or an email (TS 119 411-8, GEN-6.6.1-07)")
	}
	for _, uri := range c.URIs {
		if !webAddress(uri) {
			return invalid("a contact's URI: an https address")
		}
	}
	if c.Service != "" && !webAddress(c.Service) {
		return invalid("the service in the register: an https address")
	}
	for _, email := range c.Emails {
		a, err := mail.ParseAddress(email)
		if err != nil || a.Address != email || !ascii(email) {
			return invalid("a contact's email is not valid")
		}
	}
	return nil
}

func webAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && ascii(s)
}

// ascii: an IA5String without control characters or spaces.
func ascii(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

func checkHolder(h string) error {
	if !holder.MatchString(h) {
		return invalid("the key's holder: fikua-sign:<credential id> or external:<system>")
	}
	return nil
}

// forEnvironment puts the environment in the common name. The holder must name
// that environment and no other, so the two cannot disagree.
func forEnvironment(commonName, holder string, env Environment) (string, error) {
	if err := env.check(); err != nil {
		return "", err
	}
	if environment.MatchString(commonName) {
		return "", invalid("the common name without the environment or (TEST): they are added")
	}
	words := strings.FieldsFunc(holder, func(r rune) bool { return strings.ContainsRune("-:._", r) })
	named := false
	for _, word := range words {
		for _, known := range environments {
			if word != string(known) {
				continue
			}
			if known != env {
				return "", invalid("the environment is %s, but the holder names %s", env, known)
			}
			named = true
		}
	}
	if !named {
		return "", invalid("the environment is %s, but the holder does not name it", env)
	}
	return commonName + " " + strings.ToUpper(string(env)) + " (TEST)", nil
}
