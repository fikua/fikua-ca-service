package service

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"testing"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/testpki"
	"github.com/fikua/fikua-ca-service/internal/token"
	"github.com/fikua/fikua-ca-service/internal/token/softhsm"
)

var library string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "tokens")
	if err == nil {
		library, err = softhsm.Setup(dir, "sandbox-qtsp")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func pkcs8(key any) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: testpki.Must(x509.MarshalPKCS8PrivateKey(key))})
}

func TestImportKey(t *testing.T) {
	softhsm.Require(t, library)
	f, err := newFixture(t, sealsCA)
	if err != nil {
		t.Fatal(err)
	}
	module, err := token.Load(library)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = module.Close() }()
	hsm, err := module.Open("sandbox-qtsp", softhsm.PIN)
	if err != nil {
		t.Fatal(err)
	}

	good := pkcs8(f.seals.Key)
	for name, c := range map[string]struct {
		id  string
		key []byte
	}{
		"a root":         {"sandbox-qtsp/root", good},
		"an unknown CA":  {"sandbox-qtsp/ca-none", good},
		"another key":    {sealsCA, pkcs8(testpki.NewCA("Other", 9, nil).Key)},
		"an RSA key":     {sealsCA, pkcs8(testpki.Must(rsa.GenerateKey(rand.Reader, 2048)))},
		"not a key":      {sealsCA, []byte("x")},
		"a certificate":  {sealsCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.seals.Certificate.Raw})},
		"a broken PEM":   {sealsCA, bytes.Replace(good, []byte("PRIVATE"), []byte("EC PRIVATE"), 2)},
		"an empty input": {sealsCA, nil},
	} {
		if ImportKey(t.Context(), f.store, hsm, c.id, c.key) == nil {
			t.Errorf("%s was imported", name)
		}
	}
	// openssl ecparam writes its parameters before the key.
	sec1 := append([]byte("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: testpki.Must(x509.MarshalECPrivateKey(f.seals.Key))})...)
	if err := ImportKey(t.Context(), f.store, hsm, sealsCA, sec1); err != nil {
		t.Fatal(err)
	}
	if ImportKey(t.Context(), f.store, hsm, sealsCA, good) == nil {
		t.Error("the key was imported twice")
	}
	if _, err := New(t.Context(), f.store, func(_, key string) (crypto.Signer, error) { return hsm.Key(key) },
		"http://pki.test", t.TempDir(), ca.TestDocuments{}, Options{}, f.log); err != nil {
		t.Errorf("the service does not start with the token: %v", err)
	}
}
