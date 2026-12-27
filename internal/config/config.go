// Package config reads the service's settings from the environment, once, at start.
package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/fikua/fikua-ca-service/internal/ca"
)

// Config is everything the service needs; a missing value stops the start.
type Config struct {
	Listen      string // address of the API and /health; never routed (ADR 0024, section 2)
	DatabaseURL string

	// The administrators' tokens.
	Issuer   string // as it is in the tokens
	JWKSURL  string // the issuer's keys, reached from the server
	Audience string
	Group    string

	PKCS11Library string
	PINs          map[string]string // user PIN of each provider's token, by the token's label

	// PublicURL is where the CA certificates and the CRLs are published. It is in
	// every certificate, with http: a validator reads a CRL without TLS.
	PublicURL string
	CRLDir    string // the volume that PublicURL serves

	// Registrar is the national register of relying parties; empty: the access
	// certificates do not name a service.
	Registrar string
	// TransparencyLog puts the access certificates of Ohvea in the log. Its key
	// has to be in the token.
	TransparencyLog bool

	// TestDocuments that a person can have, besides the ones always allowed.
	TestDocuments ca.TestDocuments
}

// FromEnv reads the configuration for these providers; the error lists every
// missing or wrong value.
func FromEnv(providers []string) (Config, error) { return parse(os.Getenv, providers) }

const (
	listenDefault  = ":8080"
	libraryDefault = "/usr/lib/softhsm/libsofthsm2.so"
)

func pinName(provider string) string {
	return "PKCS11_PIN_" + strings.ToUpper(strings.ReplaceAll(provider, "-", "_"))
}

// Listen is the address of the service, for its health check.
func Listen() string { return cmp.Or(strings.TrimSpace(os.Getenv("LISTEN_ADDR")), listenDefault) }

// Token is the library and the user PIN of one provider's token, for a command
// that needs nothing else.
func Token(provider string) (library, pin string, err error) {
	pin = strings.TrimSpace(os.Getenv(pinName(provider)))
	if pin == "" {
		return "", "", fmt.Errorf("%s is required", pinName(provider))
	}
	return cmp.Or(strings.TrimSpace(os.Getenv("PKCS11_LIBRARY")), libraryDefault), pin, nil
}

func parse(get func(string) string, providers []string) (Config, error) {
	var errs []error
	value := func(name, fallback string) string {
		if v := strings.TrimSpace(get(name)); v != "" {
			return v
		}
		if fallback == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
		return fallback
	}
	address := func(name string) string {
		v := strings.TrimSuffix(value(name, ""), "/")
		if v == "" {
			return v
		}
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s must be an absolute URL", name))
		}
		return v
	}
	c := Config{
		Listen:        value("LISTEN_ADDR", listenDefault),
		DatabaseURL:   value("DATABASE_URL", ""),
		Issuer:        address("OIDC_ISSUER"),
		JWKSURL:       address("OIDC_JWKS_URL"),
		Audience:      value("OIDC_AUDIENCE", ""),
		Group:         value("OIDC_GROUP", "pki-operators"),
		PKCS11Library: value("PKCS11_LIBRARY", libraryDefault),
		PINs:          make(map[string]string, len(providers)),
		PublicURL:     address("PKI_PUBLIC_URL"),
		CRLDir:        value("CRL_DIR", ""),
	}
	if strings.TrimSpace(get("REGISTRAR_URL")) != "" {
		c.Registrar = address("REGISTRAR_URL")
	}
	switch v := strings.TrimSpace(get("TRANSPARENCY_LOG")); v {
	case "", "0":
	case "1":
		c.TransparencyLog = true
	default:
		errs = append(errs, errors.New("TRANSPARENCY_LOG must be 1 or 0"))
	}
	for _, provider := range providers {
		c.PINs[provider] = value(pinName(provider), "")
	}
	var err error
	if c.TestDocuments, err = ca.ParseTestDocuments(get("TEST_DOCUMENTS")); err != nil {
		errs = append(errs, fmt.Errorf("TEST_DOCUMENTS: %w", err))
	}
	return c, errors.Join(errs...)
}
