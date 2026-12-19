package service

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path"

	"github.com/fikua/fikua-ca-service/internal/ca"
	"github.com/fikua/fikua-ca-service/internal/register"
)

// KeyImporter puts a key in a provider's token, under a label.
type KeyImporter interface {
	Import(label string, key *ecdsa.PrivateKey) (crypto.Signer, error)
}

// ImportKey puts the key of an issuing CA of the register in its provider's
// token (fikua-docs ADR 0024, section 3): once per CA. It checks that the key is
// the CA certificate's before it imports it, and signs a test CRL with the token
// after. That CRL is not kept nor published.
func ImportKey(ctx context.Context, store *register.Register, token KeyImporter, id string, text []byte) error {
	list, err := store.Authorities(ctx)
	if err != nil {
		return err
	}
	var certificate *x509.Certificate
	for _, a := range list {
		if a.ID == id && !a.Root {
			certificate = a.Certificate
		}
	}
	if certificate == nil {
		return fmt.Errorf("%q is not an issuing CA of the register", id)
	}
	key, err := parseKey(text)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(certificate.PublicKey) {
		return fmt.Errorf("the key is not the one of %s", id)
	}
	signer, err := token.Import(path.Base(id), key)
	if err != nil {
		return err
	}
	authority, err := ca.New(certificate, signer, "")
	if err != nil {
		return err
	}
	crl, err := authority.CRL(big.NewInt(1), nil)
	if err != nil {
		return fmt.Errorf("test CRL: %w", err)
	}
	if err := crl.CheckSignatureFrom(certificate); err != nil {
		return fmt.Errorf("test CRL: %w", err)
	}
	return nil
}

// parseKey reads an unencrypted EC key, PKCS#8 or SEC 1. Its errors never have
// anything of the input.
func parseKey(text []byte) (*ecdsa.PrivateKey, error) {
	for block, rest := pem.Decode(text); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "EC PRIVATE KEY":
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		case "PRIVATE KEY":
			if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if key, ok := parsed.(*ecdsa.PrivateKey); ok {
					return key, nil
				}
			}
		}
	}
	return nil, errors.New("the input has no EC private key in PEM")
}
