package ca

import (
	"errors"
	"strings"
	"testing"
)

func TestParseTestDocuments(t *testing.T) {
	d, err := ParseTestDocuments(" IDCES-12345678Z, PASFR-AB12345,IDCES-99999999R,IDCES-12345678Z ")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(d.List(), " "); got != "IDCES-99999999R IDCES-00000000T IDCES-X0000000T IDCES-12345678Z PASFR-AB12345" {
		t.Errorf("list: %s", got)
	}
	for _, wrong := range []string{
		"12345678Z", "IDCES-12345678A", "IDCES-12345678z", "IDCFR-12345678Z", "PAS-AB12345", "PASFR-", "PASfr-AB12345", "PASFR-AB 12345",
		"IDCES-12345678Z,", "IDCES-12345678Z;PASFR-AB12345",
	} {
		_, err := ParseTestDocuments(wrong)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", wrong, err)
		} else if strings.Contains(err.Error(), "12345") {
			t.Errorf("the error repeats the number: %v", err)
		}
	}
}

// The cases that the acceptance tests of the API do not have.
func TestPersonalDocumentsInTexts(t *testing.T) {
	d, err := ParseTestDocuments("IDCES-12345678Z")
	if err != nil {
		t.Fatal(err)
	}
	for text, refused := range map[string]bool{
		"87654321X": true, "Segell 87.654.321 - x": true, "DNI87654321X": true, "ES-X1234567L_dev": true, "k 1234567 l": true,
		"1 87654321X": true, "12345678Z i 87654321X": true, "87654321 X": true, "2024X1234567L": true, "1k1234567l": true, "12345678X1234567L": true,
		"12345678Z": false, "99.999.999-R": false, "Segell 2026-12-29 A": false, "87654321A": false, "187654321X": false,
		"87654321Xarxa": false, "B12345674": false, "": false,
	} {
		if err := d.checkTexts(text); (err != nil) != refused {
			t.Errorf("%q: %v", text, err)
		}
	}
	for id, refused := range map[string]bool{
		"VATES-87654321A": true, "NTRES-m1234567a": true, "VATES-ES87654321A": true, "VATES-1X1234567L": true, // a wrong letter may be a mistake
		"VATES-12345678Z": false, "VATES-B12345674": false, "VATES-Q1234567C": false, "NTRES-SANDBOXPID": false, "VATCY-87654321A": false,
		"NTRFR-87654321X": true,
	} {
		if err := d.checkEntity(Entity{Name: "Entitat", ID: id}); (err != nil) != refused {
			t.Errorf("%q: %v", id, err)
		}
	}
	if err := d.Check(Person{Given: "87654321", Surname: "X", NationalID: "99999999R"}); err == nil {
		t.Error("the common name joins the given name and the surname")
	}
}
