package ctlog

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/fikua/fikua-ca-service/internal/testpki"
)

// The test vectors of the reference implementation of RFC 6962.
func TestRoot(t *testing.T) {
	leaves := make([][sha256.Size]byte, 0, 8)
	for _, data := range []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"} {
		leaves = append(leaves, sha256.Sum256(append([]byte{0}, testpki.Must(hex.DecodeString(data))...)))
	}
	for size, want := range map[int]string{
		0: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	} {
		if root := Root(leaves[:size]); hex.EncodeToString(root[:]) != want {
			t.Errorf("%d leaves: %x", size, root)
		}
	}
}

func TestHead(t *testing.T) {
	key := testpki.Must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	log := testpki.Must(New(key))
	e := NewEntry([]byte("tbs"), testpki.NewCA("CA", 1, nil).Certificate, time.Now())
	head := testpki.Must(log.Head([]Entry{e}, time.Now()))
	signed := append([]byte{0, 1}, milliseconds(head.Timestamp)...)
	signed = append(signed, 0, 0, 0, 0, 0, 0, 0, 1)
	leaf := e.Leaf()
	digest := sha256.Sum256(append(signed, leaf[:]...))
	if head.Size != 1 || !ecdsa.VerifyASN1(&key.PublicKey, digest[:], head.Signature[4:]) {
		t.Errorf("head %+v", head)
	}
}

func TestNewRefusesRSA(t *testing.T) {
	if _, err := New(testpki.Must(rsa.GenerateKey(rand.Reader, 2048))); err == nil {
		t.Error("an RSA key")
	}
}
