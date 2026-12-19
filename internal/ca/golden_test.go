package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"
)

// The certificates of testdata/ were issued by pki/pki.sh of fikua-platform-iac
// (OpenSSL) with throwaway CAs. The subject and every extension, in order, must
// be the same bytes: a client sees no difference between the two.
func TestSameCertificatesAsPKIScript(t *testing.T) {
	entity := func(name, id string) Entity { return Entity{Name: name, ID: id} }
	corporate := entity("Entitat/Prova, S.L.", "VATES-B00000000")
	contact := Contact{Host: "rp.example.com", URIs: []string{"https://rp.example.com/contact"}, Emails: []string{"help@example.com"}}
	sealName, err := forEnvironment("Sandbox X", "fikua-sign:sandbox-x-dev-001", "dev")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		profile Profile
		ca      string
		path    string
		subject func() ([]byte, error)
		contact *Contact
	}{
		{ProfilePerson, "ca-persons", "sandbox-qtsp/ca-persons",
			Person{Given: "Núria", Surname: "Prova Exemple", NationalID: "99999999R"}.subject, nil},
		{ProfilePersonCorporate, "ca-persons", "sandbox-qtsp/ca-persons",
			Person{Given: "Núria", Surname: "Prova Exemple", Passport: "AB123456", PassportFrom: "PT", Entity: &corporate}.subject, nil},
		{ProfileSeal, "ca-seals", "sandbox-qtsp/ca-seals",
			Legal{Country: "ES", Entity: entity("Sandbox X (TEST)", "NTRES-SANDBOXX"), Name: sealName}.subject, nil},
		{ProfileWallet, "ca-seals", "sandbox-qtsp/ca-seals",
			Legal{Country: "ES", Entity: entity("Sandbox W (TEST)", "NTRES-SANDBOXW"), Name: "Sandbox W (TEST)"}.subject, nil},
		{ProfileAccess, "ca-access-dev", "sandbox-access/ca-access-dev",
			Legal{Country: "ES", Entity: entity("Sandbox RP (TEST)", "NTRES-SANDBOXRP"), Unit: "Unit", Name: "Sandbox RP (TEST)"}.subject, &contact},
	}
	for _, test := range tests {
		t.Run(string(test.profile), func(t *testing.T) {
			want, issuer := readCertificate(t, string(test.profile)), readCertificate(t, test.ca)
			subject, err := test.subject()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(subject, want.RawSubject) {
				t.Errorf("subject\n got %x\nwant %x", subject, want.RawSubject)
			}
			got, err := extensions(test.profile, want.PublicKey.(*ecdsa.PublicKey), issuer, "http://pki.fikua.com/"+test.path, test.contact)
			if err != nil {
				t.Fatal(err)
			}
			compareExtensions(t, got, want.Extensions)
			if validity := want.NotAfter.Sub(want.NotBefore); validity != leafValidity {
				t.Errorf("validity %s, want %s", leafValidity, validity)
			}
		})
	}
}

func compareExtensions(t *testing.T, got, want []pkix.Extension) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d extensions, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Id.Equal(want[i].Id) || got[i].Critical != want[i].Critical || !bytes.Equal(got[i].Value, want[i].Value) {
			t.Errorf("extension %d\n got %s %t %s\nwant %s %t %s", i, got[i].Id, got[i].Critical, hex.EncodeToString(got[i].Value),
				want[i].Id, want[i].Critical, hex.EncodeToString(want[i].Value))
		}
	}
}

func readCertificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}
