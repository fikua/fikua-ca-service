// Package ctlog is a small certificate transparency log for the access
// certificates (ARF 3.0, CT_01 to CT_04). Its structures are those of RFC 6962:
// RFC 9162, which the ARF cites, has no log or library in use. The entries are
// published in one file, not with the HTTP API of the RFC.
package ctlog

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"
)

// OID of the extension with the timestamps (RFC 6962, 3.3).
var OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

const (
	v1             = 0
	certificateSCT = 0 // signature types
	treeHash       = 1
	precertEntry   = 1
)

// Entry is a certificate before its timestamps, as the log signs it.
type Entry struct {
	Timestamp     time.Time // to the millisecond
	IssuerKeyHash [sha256.Size]byte
	TBS           []byte
}

// NewEntry of a certificate that issuer is about to sign.
func NewEntry(tbs []byte, issuer *x509.Certificate, at time.Time) Entry {
	return Entry{Timestamp: at.Truncate(time.Millisecond), IssuerKeyHash: sha256.Sum256(issuer.RawSubjectPublicKeyInfo), TBS: tbs}
}

func uint24(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

func milliseconds(at time.Time) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(at.UnixMilli())) //nolint:gosec // After 1970.
}

// content is what both the leaf and the timestamp have of the entry.
func (e Entry) content() []byte {
	return slices.Concat(milliseconds(e.Timestamp), []byte{0, precertEntry}, e.IssuerKeyHash[:],
		uint24(len(e.TBS)), e.TBS, []byte{0, 0})
}

// Leaf hash of the entry in the tree (RFC 6962, 2.1 and 3.4).
func (e Entry) Leaf() [sha256.Size]byte {
	return sha256.Sum256(slices.Concat([]byte{0, v1, 0}, e.content()))
}

// Root of the tree with these leaves (RFC 6962, 2.1).
func Root(leaves [][sha256.Size]byte) [sha256.Size]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	split := 1
	for split*2 < len(leaves) {
		split *= 2
	}
	left, right := Root(leaves[:split]), Root(leaves[split:])
	return sha256.Sum256(slices.Concat([]byte{1}, left[:], right[:]))
}

// Log signs with its own key, which is not the key of any CA.
type Log struct {
	key  crypto.Signer
	spki []byte
	id   [sha256.Size]byte
}

// New is the log of an EC P-256 key.
func New(key crypto.Signer) (*Log, error) {
	if _, ok := key.Public().(*ecdsa.PublicKey); !ok {
		return nil, errors.New("the key of the log is not EC")
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, fmt.Errorf("the key of the log: %w", err)
	}
	return &Log{key: key, spki: spki, id: sha256.Sum256(spki)}, nil
}

// PublicKey (SPKI, DER), which the wallets have.
func (l *Log) PublicKey() []byte { return l.spki }

// sign gives a digitally-signed of TLS: SHA-256 with ECDSA.
func (l *Log) sign(data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	signature, err := l.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign with the key of the log: %w", err)
	}
	return slices.Concat([]byte{4, 3}, binary.BigEndian.AppendUint16(nil, uint16(len(signature))), signature), nil //nolint:gosec // About 70 bytes.
}

// Extension with the timestamp of the entry, for the certificate.
func (l *Log) Extension(e Entry) (pkix.Extension, error) {
	signature, err := l.sign(slices.Concat([]byte{v1, certificateSCT}, e.content()))
	if err != nil {
		return pkix.Extension{}, err
	}
	sct := slices.Concat([]byte{v1}, l.id[:], milliseconds(e.Timestamp), []byte{0, 0}, signature)
	size := func(b []byte) []byte { return binary.BigEndian.AppendUint16(nil, uint16(len(b))) } //nolint:gosec // About 120 bytes.
	list := slices.Concat(size(sct), sct)
	value, err := asn1.Marshal(slices.Concat(size(list), list))
	return pkix.Extension{Id: OID, Value: value}, err
}

// Head is the signed state of the tree (RFC 6962, 3.5).
type Head struct {
	Size      int
	Timestamp time.Time
	Root      [sha256.Size]byte
	Signature []byte
}

// Head of the tree with these entries, in order.
func (l *Log) Head(entries []Entry, at time.Time) (Head, error) {
	leaves := make([][sha256.Size]byte, len(entries))
	for i, e := range entries {
		leaves[i] = e.Leaf()
	}
	h := Head{Size: len(entries), Timestamp: at.Truncate(time.Millisecond), Root: Root(leaves)}
	var err error
	h.Signature, err = l.sign(slices.Concat([]byte{v1, treeHash}, milliseconds(h.Timestamp),
		binary.BigEndian.AppendUint64(nil, uint64(h.Size)), h.Root[:])) //nolint:gosec // Never negative.
	return h, err
}
