// Package pkifolder reads the register that pki/pki.sh of fikua-platform-iac
// keeps in files, to import it once (fikua-docs ADR 0024, section 7). It trusts
// none of the files alone: the certificates, index.txt, issued.tsv and the CRL
// of each CA must say the same.
package pkifolder

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
)

// operator is who approved what pki.sh issued and revoked: its files do not name
// a person, only that its operator did it.
const operator = "pki.sh"

// p12 is a test person's key file; the others are those of package ca.
var holderFormat = regexp.MustCompile(`^(p12|fikua-sign|external):\S+$`)

var leafProfiles = []ca.Profile{
	ca.ProfilePerson, ca.ProfilePersonCorporate, ca.ProfileSeal, ca.ProfileWallet, ca.ProfileAccess,
}

// Read the folder: every CA of every provider, and the certificates that the
// PKI only registers.
func Read(dir string) (register.Snapshot, error) {
	var s register.Snapshot
	roots, err := filepath.Glob(filepath.Join(dir, "providers", "*", "root"))
	if err != nil {
		return s, err
	}
	if len(roots) == 0 {
		return s, fmt.Errorf("%s has no providers/*/root", dir)
	}
	for _, root := range roots {
		if err := readProvider(&s, filepath.Dir(root)); err != nil {
			return register.Snapshot{}, err
		}
	}
	for folder, profile := range map[string]ca.Profile{
		"list-signers": register.ProfileListSigner, "legacy": register.ProfileLegacyCA,
	} {
		files, err := filepath.Glob(filepath.Join(dir, "registered", folder, "*.pem"))
		if err != nil {
			return register.Snapshot{}, err
		}
		for _, file := range files {
			certificate, err := readCertificate(file)
			if err != nil {
				return register.Snapshot{}, err
			}
			s.Entries = append(s.Entries, register.Entry{Profile: profile, ApprovedBy: operator, Certificate: certificate})
		}
	}
	return s, nil
}

func readProvider(s *register.Snapshot, dir string) error {
	name := filepath.Base(dir)
	root, issued, err := readAuthority(filepath.Join(dir, "root"), name+"/root", nil)
	if err != nil {
		return err
	}
	s.Authorities = append(s.Authorities, root)
	s.Entries = append(s.Entries, issued...)

	folders, err := filepath.Glob(filepath.Join(dir, "ca-*"))
	if err != nil {
		return err
	}
	for _, folder := range folders {
		id := name + "/" + filepath.Base(folder)
		authority, leaves, err := readAuthority(folder, id, root.Certificate)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(issued, func(e register.Entry) bool { return e.Certificate.Equal(authority.Certificate) }) {
			return fmt.Errorf("%s: its certificate is not in the register of its root", id)
		}
		s.Authorities = append(s.Authorities, authority)
		s.Entries = append(s.Entries, leaves...)
	}
	return nil
}

// readAuthority reads a CA's folder. Without a root, the CA is one.
func readAuthority(dir, id string, root *x509.Certificate) (register.Authority, []register.Entry, error) {
	a := register.Authority{ID: id, Root: root == nil}
	fail := func(err error) (register.Authority, []register.Entry, error) {
		return register.Authority{}, nil, fmt.Errorf("%s: %w", id, err)
	}
	var err error
	if a.Certificate, err = readCertificate(filepath.Join(dir, "cert.pem")); err != nil {
		return fail(err)
	}
	if root == nil {
		root = a.Certificate
	}
	if err := a.Certificate.CheckSignatureFrom(root); err != nil {
		return fail(fmt.Errorf("cert.pem is not signed by its root: %w", err))
	}
	entries, err := readIndex(dir)
	if err != nil {
		return fail(err)
	}
	if err := describe(dir, a, entries); err != nil {
		return fail(err)
	}
	for i := range entries {
		entries[i].Authority = id
		if err := entries[i].Certificate.CheckSignatureFrom(a.Certificate); err != nil {
			return fail(fmt.Errorf("certificate %s: %w", register.Serial(entries[i].Certificate.SerialNumber), err))
		}
	}
	if a.CRL, err = readCRL(dir, a.Certificate, entries); err != nil {
		return fail(err)
	}
	return a, entries, nil
}

// readIndex joins index.txt with the certificates of certs/.
func readIndex(dir string) ([]register.Entry, error) {
	lines, err := readLines(filepath.Join(dir, "index.txt"))
	if err != nil {
		return nil, err
	}
	entries := make([]register.Entry, 0, len(lines))
	for n, line := range lines {
		// status, expiry, revocation, serial number, file, subject
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			return nil, fmt.Errorf("index.txt, line %d: %d fields, not 6", n+1, len(fields))
		}
		entry, err := indexEntry(dir, fields[0], fields[1], fields[2], fields[3])
		if err != nil {
			return nil, fmt.Errorf("index.txt, line %d: %w", n+1, err)
		}
		entries = append(entries, entry)
	}
	files, err := filepath.Glob(filepath.Join(dir, "certs", "*.pem"))
	if err != nil {
		return nil, err
	}
	// Every line has read the file of its serial number, so a different count
	// is a file without a line, or a line twice.
	if len(files) != len(entries) {
		return nil, fmt.Errorf("index.txt has %d certificates and certs/ has %d", len(entries), len(files))
	}
	return entries, nil
}

func indexEntry(dir, status, expiry, revocation, serial string) (register.Entry, error) {
	e := register.Entry{ApprovedBy: operator}
	var err error
	if e.Certificate, err = readCertificate(filepath.Join(dir, "certs", filepath.Base(serial)+".pem")); err != nil {
		return e, err
	}
	if got := register.Serial(e.Certificate.SerialNumber); got != serial {
		return e, fmt.Errorf("the certificate of %s has the serial number %s", serial, got)
	}
	until, err := parseTime(expiry)
	if err != nil {
		return e, err
	}
	if !until.Equal(e.Certificate.NotAfter) {
		return e, fmt.Errorf("%s expires at another time than its certificate", serial)
	}
	switch status {
	case "V", "E": // E: valid until it expired
		if revocation != "" {
			return e, fmt.Errorf("%s has a revocation but is not revoked", serial)
		}
	case "R":
		date, reason, found := strings.Cut(revocation, ",")
		if !found {
			reason = "unspecified"
		}
		at, err := parseTime(date)
		if err != nil {
			return e, err
		}
		e.Revocation = &register.Revocation{At: at, Reason: ca.Reason(reason), By: operator}
		if err := e.Revocation.Reason.Check(); err != nil {
			return e, err
		}
	default:
		return e, fmt.Errorf("unknown status %q", status)
	}
	return e, nil
}

// describe sets the profile and the holder: from issued.tsv, or what they are in
// the register of a root.
func describe(dir string, a register.Authority, entries []register.Entry) error {
	if a.Root {
		for i := range entries {
			entries[i].Profile = register.ProfileIssuingCA
			if entries[i].Certificate.Equal(a.Certificate) {
				entries[i].Profile = register.ProfileRoot
			}
		}
		return nil
	}
	issued, err := readIssued(dir)
	if err != nil {
		return err
	}
	if len(issued) != len(entries) {
		return fmt.Errorf("issued.tsv has %d certificates and index.txt has %d", len(issued), len(entries))
	}
	for i := range entries {
		serial := register.Serial(entries[i].Certificate.SerialNumber)
		fields, ok := issued[serial]
		if !ok {
			return fmt.Errorf("%s is not in issued.tsv", serial)
		}
		if err := describeLeaf(&entries[i], fields); err != nil {
			return fmt.Errorf("%s: %w", serial, err)
		}
	}
	return nil
}

// readIssued gives the fields of issued.tsv (serial, issued, profile, key,
// subject) by serial number.
func readIssued(dir string) (map[string][]string, error) {
	lines, err := readLines(filepath.Join(dir, "issued.tsv"))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 || lines[0] != "serial\tissued\tprofile\tkey\tsubject" {
		return nil, errors.New("issued.tsv does not have its header")
	}
	issued := make(map[string][]string, len(lines))
	for n, line := range lines[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			return nil, fmt.Errorf("issued.tsv, line %d: %d fields, not 5", n+2, len(fields))
		}
		if _, twice := issued[fields[0]]; twice {
			return nil, fmt.Errorf("issued.tsv has %s twice", fields[0])
		}
		issued[fields[0]] = fields
	}
	return issued, nil
}

func describeLeaf(e *register.Entry, fields []string) error {
	e.Profile, e.Holder = ca.Profile(fields[2]), fields[3]
	if !slices.Contains(leafProfiles, e.Profile) {
		return fmt.Errorf("unknown profile %q", e.Profile)
	}
	if !holderFormat.MatchString(e.Holder) {
		return fmt.Errorf("unknown holder %q", e.Holder)
	}
	subject, err := register.Name(e.Certificate.RawSubject)
	if err != nil {
		return err
	}
	if subject != fields[4] {
		return errors.New("issued.tsv has another subject than its certificate")
	}
	return nil
}

// readCRL checks the last CRL: signed by the CA, with the number before the next
// one, and with exactly the revoked certificates of the index.
func readCRL(dir string, issuer *x509.Certificate, entries []register.Entry) (*x509.RevocationList, error) {
	block, err := readPEM(filepath.Join(dir, "crl.pem"), "X509 CRL")
	if err != nil {
		return nil, err
	}
	crl, err := x509.ParseRevocationList(block)
	if err != nil {
		return nil, fmt.Errorf("crl.pem: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("crl.pem: %w", err)
	}
	text, err := os.ReadFile(filepath.Join(dir, "crlnumber"))
	if err != nil {
		return nil, err
	}
	next, ok := new(big.Int).SetString(strings.TrimSpace(string(text)), 16)
	if !ok {
		return nil, errors.New("crlnumber cannot be read")
	}
	if crl.Number == nil || new(big.Int).Add(crl.Number, big.NewInt(1)).Cmp(next) != 0 {
		return nil, errors.New("crl.pem does not have the number before crlnumber")
	}
	listed := make(map[string]time.Time, len(crl.RevokedCertificateEntries))
	for _, r := range crl.RevokedCertificateEntries {
		listed[register.Serial(r.SerialNumber)] = r.RevocationTime
	}
	revoked := 0
	for _, e := range entries {
		if e.Revocation == nil {
			continue
		}
		revoked++
		serial := register.Serial(e.Certificate.SerialNumber)
		if at, ok := listed[serial]; !ok || !at.Equal(e.Revocation.At) {
			return nil, fmt.Errorf("%s is revoked in index.txt, but not in crl.pem at the same time", serial)
		}
	}
	if revoked != len(listed) {
		return nil, fmt.Errorf("crl.pem has %d certificates and index.txt has %d revoked", len(listed), revoked)
	}
	return crl, nil
}

// parseTime reads a UTCTime or a GeneralizedTime, as OpenSSL writes them.
func parseTime(text string) (time.Time, error) {
	layout := "060102150405Z"
	if len(text) == len("20060102150405Z") {
		layout = "20060102150405Z"
	}
	at, err := time.Parse(layout, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("unknown time %q", text)
	}
	return at, nil
}

func readLines(file string) ([]string, error) {
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	text = bytes.TrimRight(text, "\n")
	if len(text) == 0 {
		return nil, nil
	}
	return strings.Split(string(text), "\n"), nil
}

func readCertificate(file string) (*x509.Certificate, error) {
	der, err := readPEM(file, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
	}
	return certificate, nil
}

func readPEM(file, kind string) ([]byte, error) {
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != kind {
		return nil, fmt.Errorf("%s is not a PEM %s", filepath.Base(file), kind)
	}
	return block.Bytes, nil
}
