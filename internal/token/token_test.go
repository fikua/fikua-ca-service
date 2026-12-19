package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/fikua/fikua-ca-service/internal/token/softhsm"
)

var library string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "softhsm")
	if err == nil {
		library, err = softhsm.Setup(dir, "one", "two")
	}
	if err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func module(t *testing.T) *Module {
	t.Helper()
	softhsm.Require(t, library)
	m, err := Load(library)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func open(t *testing.T, m *Module, label string) *Token {
	t.Helper()
	token, err := m.Open(label, softhsm.PIN)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func verifies(t *testing.T, key crypto.Signer) {
	t.Helper()
	digest := sha256.Sum256([]byte(t.Name()))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Error(err)
		return
	}
	if !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], signature) {
		t.Error("the signature does not verify")
	}
}

func TestGeneratedKeySignsAlsoAfterALogin(t *testing.T) {
	m := module(t)
	token := open(t, m, "one")
	generated, err := token.Generate("generated")
	if err != nil {
		t.Fatal(err)
	}
	verifies(t, generated)
	if err := token.Close(); err != nil {
		t.Fatal(err)
	}

	found, err := open(t, m, "one").Key("generated")
	if err != nil {
		t.Fatal(err)
	}
	verifies(t, found)
	if !found.Public().(*ecdsa.PublicKey).Equal(generated.Public()) {
		t.Error("another key after the login")
	}
}

func TestImportedKeyKeepsItsPublicKeyAndDoesNotLeave(t *testing.T) {
	token := open(t, module(t), "one")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := token.Import("imported", key)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(imported.Public()) {
		t.Error("the token has another key")
	}
	verifies(t, imported)

	handle, err := token.find(pkcs11.CKO_PRIVATE_KEY, "imported")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.ctx.GetAttributeValue(token.session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
	}); err == nil {
		t.Error("the private key can be read")
	}
	flags, err := token.ctx.GetAttributeValue(token.session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
	})
	if err != nil || flags[0].Value[0] != 1 || flags[1].Value[0] != 0 {
		t.Errorf("want sensitive and not extractable: %v", err)
	}
}

func TestALabelIsUsedOnce(t *testing.T) {
	token := open(t, module(t), "one")
	if _, err := token.Generate("once"); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Generate("once"); err == nil {
		t.Error("a second key with the same label")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := token.Import("once", key); err == nil {
		t.Error("an imported key with the same label")
	}
}

func TestTokensAreApart(t *testing.T) {
	m := module(t)
	one, two := open(t, m, "one"), open(t, m, "two")
	if _, err := one.Generate("only-in-one"); err != nil {
		t.Fatal(err)
	}
	if _, err := two.Key("only-in-one"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestSeveralSignaturesAtOnce(t *testing.T) {
	key, err := open(t, module(t), "two").Generate("concurrent")
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() { verifies(t, key) })
	}
	group.Wait()
}

func TestRefusals(t *testing.T) {
	m := module(t)
	if _, err := m.Open("absent", softhsm.PIN); err == nil {
		t.Error("opened a token that is not there")
	}
	if _, err := m.Open("one", "wrong"); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a wrong PIN must fail, without the PIN in the error: %v", err)
	}
	token := open(t, m, "one")
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := token.Import("p384", p384); err == nil {
		t.Error("imported a P-384 key")
	}
	key, err := token.Generate("refusals")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384); err == nil {
		t.Error("signed a SHA-384 digest")
	}
}
