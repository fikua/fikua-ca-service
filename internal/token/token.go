// Package token keeps the issuing CAs' keys in a PKCS#11 token and signs with
// them there (fikua-docs ADR 0024, section 3). One token per provider, with its
// own user PIN. Only EC P-256 keys.
package token

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/miekg/pkcs11"
)

// ErrNotFound: the token has no key with that label.
var ErrNotFound = errors.New("no such key in the token")

const coordinate = 32 // bytes of a P-256 coordinate

var p256Params = mustMarshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})

// Module is a PKCS#11 library. A process initialises a library once, so every
// token of the same library opens from the same Module.
type Module struct{ ctx *pkcs11.Ctx }

// Load loads and initialises the library at path.
func Load(path string) (*Module, error) {
	ctx := pkcs11.New(path)
	if ctx == nil {
		return nil, fmt.Errorf("cannot load the PKCS#11 library %s", path)
	}
	if err := ctx.Initialize(); err != nil {
		ctx.Destroy()
		return nil, fmt.Errorf("initialise the PKCS#11 library: %w", err)
	}
	return &Module{ctx: ctx}, nil
}

// Close ends every session of the library.
func (m *Module) Close() error {
	defer m.ctx.Destroy()
	return m.ctx.Finalize()
}

// Token is one logged-in token. Its single session does one operation at a
// time: a CA signs a few certificates a day.
type Token struct {
	ctx     *pkcs11.Ctx
	mu      sync.Mutex
	session pkcs11.SessionHandle
}

// Open logs in to the token with that label. Labels must be unique: with two
// equal ones it is not possible to know which token holds the keys.
func (m *Module) Open(label, pin string) (*Token, error) {
	slots, err := m.ctx.GetSlotList(true)
	if err != nil {
		return nil, fmt.Errorf("list the tokens: %w", err)
	}
	var found []uint
	for _, slot := range slots {
		info, err := m.ctx.GetTokenInfo(slot)
		if err != nil {
			return nil, fmt.Errorf("read a token's label: %w", err)
		}
		if info.Label == label {
			found = append(found, slot)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("%d tokens with the label %q, want one", len(found), label)
	}
	session, err := m.ctx.OpenSession(found[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, fmt.Errorf("open a session with token %q: %w", label, err)
	}
	if err := m.ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
		_ = m.ctx.CloseSession(session)
		return nil, fmt.Errorf("log in to token %q: %w", label, err)
	}
	return &Token{ctx: m.ctx, session: session}, nil
}

// Close ends the session; the token logs out with its last one.
func (t *Token) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ctx.CloseSession(t.session)
}

// Key is the key with that label. It signs in the token.
func (t *Token) Key(label string) (crypto.Signer, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.key(label)
}

// Generate makes a key in the token, which never leaves it.
func (t *Token) Generate(label string) (crypto.Signer, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.free(label); err != nil {
		return nil, err
	}
	mechanism := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}
	if _, _, err := t.ctx.GenerateKeyPair(t.session, mechanism, publicTemplate(label, nil), privateTemplate(label)); err != nil {
		return nil, fmt.Errorf("generate key %q: %w", label, err)
	}
	return t.key(label)
}

// Import puts an existing key in the token, sensitive and not extractable. It
// is only for the one-time import of the issuing CAs' keys (ADR 0024, section 3).
func (t *Token) Import(label string, key *ecdsa.PrivateKey) (crypto.Signer, error) {
	if key.Curve != elliptic.P256() {
		return nil, errors.New("only P-256 keys")
	}
	private, err := key.ECDH()
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.free(label); err != nil {
		return nil, err
	}
	point, err := asn1.Marshal(private.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	public, err := t.ctx.CreateObject(t.session, append(publicTemplate(label, point),
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC)))
	if err != nil {
		return nil, fmt.Errorf("import public key %q: %w", label, err)
	}
	if _, err := t.ctx.CreateObject(t.session, append(privateTemplate(label),
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, p256Params),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, private.Bytes()))); err != nil {
		// Half a key would block a second try.
		return nil, errors.Join(fmt.Errorf("import key %q: %w", label, err), t.ctx.DestroyObject(t.session, public))
	}
	return t.key(label)
}

func publicTemplate(label string, point []byte) []*pkcs11.Attribute {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(label)),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, p256Params),
	}
	if point != nil {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, point))
	}
	return template
}

func privateTemplate(label string) []*pkcs11.Attribute {
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(label)),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
	}
}

// free fails if the label is taken: PKCS#11 accepts two objects with one label.
func (t *Token) free(label string) error {
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		_, err := t.find(class, label)
		if err == nil {
			return fmt.Errorf("the token already has a key %q", label)
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

func (t *Token) key(label string) (crypto.Signer, error) {
	private, err := t.find(pkcs11.CKO_PRIVATE_KEY, label)
	if err != nil {
		return nil, err
	}
	public, err := t.find(pkcs11.CKO_PUBLIC_KEY, label)
	if err != nil {
		return nil, err
	}
	attributes, err := t.ctx.GetAttributeValue(t.session, public, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", label, err)
	}
	publicKey, err := parsePoint(attributes[0].Value)
	if err != nil {
		return nil, fmt.Errorf("public key %q: %w", label, err)
	}
	return &signer{token: t, private: private, public: publicKey}, nil
}

func (t *Token) find(class uint, label string) (pkcs11.ObjectHandle, error) {
	if err := t.ctx.FindObjectsInit(t.session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}); err != nil {
		return 0, fmt.Errorf("search key %q: %w", label, err)
	}
	found, _, err := t.ctx.FindObjects(t.session, 2)
	if err := errors.Join(err, t.ctx.FindObjectsFinal(t.session)); err != nil {
		return 0, fmt.Errorf("search key %q: %w", label, err)
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("%w: %q", ErrNotFound, label)
	case 1:
		return found[0], nil
	default:
		return 0, fmt.Errorf("more than one key %q in the token", label)
	}
}

// parsePoint reads CKA_EC_POINT: an OCTET STRING with the uncompressed point.
func parsePoint(der []byte) (*ecdsa.PublicKey, error) {
	var point []byte
	if rest, err := asn1.Unmarshal(der, &point); err != nil || len(rest) > 0 {
		return nil, errors.New("not an EC point")
	}
	// Checks the length, the format and that the point is on the curve.
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil, fmt.Errorf("not a P-256 point: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(point[1 : 1+coordinate]),
		Y:     new(big.Int).SetBytes(point[1+coordinate:]),
	}, nil
}

type signer struct {
	token   *Token
	private pkcs11.ObjectHandle
	public  *ecdsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.public }

// Sign signs a SHA-256 digest; the token takes its own random value.
func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, errors.New("only SHA-256 digests")
	}
	s.token.mu.Lock()
	defer s.token.mu.Unlock()
	ctx, session := s.token.ctx, s.token.session
	if err := ctx.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, s.private); err != nil {
		return nil, fmt.Errorf("sign in the token: %w", err)
	}
	raw, err := ctx.Sign(session, digest)
	if err != nil {
		return nil, fmt.Errorf("sign in the token: %w", err)
	}
	if len(raw) != 2*coordinate {
		return nil, fmt.Errorf("the token's signature has %d bytes", len(raw))
	}
	// PKCS#11 gives r || s; X.509 wants them in DER.
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(raw[:coordinate]), new(big.Int).SetBytes(raw[coordinate:]),
	})
}

func mustMarshal(v any) []byte {
	der, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return der
}
