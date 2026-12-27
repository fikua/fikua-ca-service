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
