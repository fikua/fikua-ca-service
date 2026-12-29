package ca

import (
	"regexp"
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

// Check that the person has a test document, and that the other data have no
// document of a person. The errors do not say the number: it may be a real one.
func (d TestDocuments) Check(p Person) error {
	if err := d.checkTexts(p.Given, p.Surname, p.Given+" "+p.Surname); err != nil {
		return err
	}
	if p.Entity != nil {
		if err := d.checkEntity(*p.Entity); err != nil {
			return err
		}
	}
	document, err := p.serialNumber()
	if err != nil {
		return err
	}
	if strings.HasPrefix(p.Passport, passportPrefix) || slices.Contains(d.List(), document) {
		return nil
	}
	return invalid("the document is not one of the test documents (GET /admin/v1/test-documents)")
}

// CheckLegal is Check for a legal person and the holder of its key.
func (d TestDocuments) CheckLegal(holder string, l Legal) error {
	if err := d.checkEntity(l.Entity); err != nil {
		return err
	}
	return d.checkTexts(l.Unit, l.Name, holder)
}

var (
	// personalID is a DNI (8 digits and a letter), a NIE (X, Y or Z) or the NIF
	// of a person without them (K, L or M), also with dots, hyphens or spaces.
	// A longer number does not have a DNI, but a digit can go before a letter.
	personalID = regexp.MustCompile(`((?:^|[^0-9])[0-9]|[XYZKLM])((?:[^0-9A-Z]{0,3}[0-9]){7})[^0-9A-Z]{0,3}([A-Z])(?:[^0-9A-Z]|$)`)
	// personalNIF is the same at the end of a Spanish entity's identifier. A
	// company's NIF starts with another letter, so the last one is not checked.
	personalNIF = regexp.MustCompile(`^[A-Z]{3}ES-(?:.*[^0-9])?([0-9]{8}[A-Z]|[XYZKLM][0-9]{7}[A-Z])$`)
	separators  = regexp.MustCompile(`[^0-9A-Z]`)
)

func (d TestDocuments) checkEntity(e Entity) error {
	if m := personalNIF.FindStringSubmatch(strings.ToUpper(e.ID)); m != nil && !d.allowed(m[1]) {
		return invalid("the entity's identifier is the document of a person, and not one of the test documents (GET /admin/v1/test-documents)")
	}
	return d.checkTexts(e.ID, e.Name)
}

// checkTexts refuses a text with a person's document. Only one with the right
// letter is a document: a date and a letter are not.
func (d TestDocuments) checkTexts(texts ...string) error {
	for _, text := range texts {
		rest := strings.ToUpper(text)
		for m := personalID.FindStringSubmatchIndex(rest); m != nil; m = personalID.FindStringSubmatchIndex(rest) {
			first := m[3] - 1 // the group can start with what goes before the number
			id := separators.ReplaceAllString(rest[first:m[5]], "") + rest[m[6]:m[7]]
			if controlLetter(id[:len(id)-1]) == id[len(id)-1] && !d.allowed(id) {
				return invalid("a text has the document of a person, and not one of the test documents (GET /admin/v1/test-documents)")
			}
			rest = rest[first+1:]
		}
	}
	return nil
}

func (d TestDocuments) allowed(id string) bool { return slices.Contains(d.List(), "IDCES-"+id) }
