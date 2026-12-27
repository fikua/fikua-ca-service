package ca

import (
	"slices"
	"strings"
)

// The PKI only certifies fictitious persons (its PDS, section 8), so a person's
// document must be one that nobody has.

// passportPrefix starts the number of every passport that is free to use.
const passportPrefix = "TEST"

// alwaysAllowed: the DNI and NIE that Spanish test systems use.
var alwaysAllowed = []string{"IDCES-99999999R", "IDCES-00000000T", "IDCES-X0000000T"}

// TestDocuments are the documents that a person's certificate can have, as they
// are in its serialNumber (EN 319 412-1, 5.1.3). The zero value has the ones
// that are always allowed.
type TestDocuments struct{ authorised []string }

// ParseTestDocuments reads the documents authorised besides the ones that are
// always allowed: "IDCES-…" (DNI or NIE) or "PAS<country>-…", separated by
// commas. An error says the position of the wrong one, never its number.
func ParseTestDocuments(list string) (TestDocuments, error) {
	var d TestDocuments
	if strings.TrimSpace(list) == "" {
		return d, nil
	}
	for i, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if !validDocument(item) {
			return TestDocuments{}, invalid("test document %d of the list: IDCES- and a DNI or NIE, or PAS, a country, - and a number", i+1)
		}
		if !slices.Contains(d.List(), item) {
			d.authorised = append(d.authorised, item)
		}
	}
	return d, nil
}

func validDocument(serialNumber string) bool {
	kind, number, _ := strings.Cut(serialNumber, "-")
	p := Person{NationalID: number}
	if from, ok := strings.CutPrefix(kind, "PAS"); ok {
		p = Person{Passport: number, PassportFrom: from}
	}
	got, err := p.serialNumber()
	return err == nil && got == serialNumber
}

// List of the documents, without the passports that start with PassportPrefix.
func (d TestDocuments) List() []string {
	return slices.Concat(alwaysAllowed, d.authorised)
}

// PassportPrefix starts the number of the passports that are always allowed.
func (TestDocuments) PassportPrefix() string { return passportPrefix }

// Check that the person has a test document. The error does not say the number:
// it may be a real one.
func (d TestDocuments) Check(p Person) error {
	document, err := p.serialNumber()
	if err != nil {
		return err
	}
	if strings.HasPrefix(p.Passport, passportPrefix) || slices.Contains(d.List(), document) {
		return nil
	}
	return invalid("the document is not one of the test documents (GET /admin/v1/test-documents)")
}
