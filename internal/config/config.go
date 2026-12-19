// Package config reads the service's settings from the environment, once, at start.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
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

	PublicURL string // where the CA certificates and the CRLs are published
	CRLDir    string // the volume that PublicURL serves
}

// FromEnv reads the configuration for these providers; the error lists every
// missing or wrong value.
func FromEnv(providers []string) (Config, error) { return parse(os.Getenv, providers) }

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
	address := func(name, fallback string) string {
		v := strings.TrimSuffix(value(name, fallback), "/")
		if v == "" {
			return v
		}
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s must be an absolute URL", name))
		}
		return v
	}
	c := Config{
		Listen:        value("LISTEN_ADDR", ":8080"),
		DatabaseURL:   value("DATABASE_URL", ""),
		Issuer:        address("OIDC_ISSUER", ""),
		JWKSURL:       address("OIDC_JWKS_URL", ""),
		Audience:      value("OIDC_AUDIENCE", ""),
		Group:         value("OIDC_GROUP", "pki-operators"),
		PKCS11Library: value("PKCS11_LIBRARY", "/usr/lib/softhsm/libsofthsm2.so"),
		PINs:          make(map[string]string, len(providers)),
		// In every certificate: the CRLs and the CA certificates are read over http.
		PublicURL: address("PKI_PUBLIC_URL", "http://pki.fikua.com"),
		CRLDir:    value("CRL_DIR", ""),
	}
	for _, provider := range providers {
		c.PINs[provider] = value("PKCS11_PIN_"+strings.ToUpper(strings.ReplaceAll(provider, "-", "_")), "")
	}
	return c, errors.Join(errs...)
}
