package config

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	env := map[string]string{
		"DATABASE_URL": "postgres://db/fikua", "OIDC_ISSUER": "https://auth.test/realms/fikua/",
		"OIDC_JWKS_URL": "http://keycloak/certs", "OIDC_AUDIENCE": "https://console.test", "CRL_DIR": "/crl", "PKI_PUBLIC_URL": "http://pki.test/",
		"PKCS11_PIN_SANDBOX_QTSP": "1234",
	}
	get := func(name string) string { return env[name] }
	c, err := parse(get, []string{"sandbox-qtsp"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://auth.test/realms/fikua" || c.Group != "pki-operators" || c.PublicURL != "http://pki.test" ||
		c.PINs["sandbox-qtsp"] != "1234" || c.Listen != ":8080" {
		t.Errorf("config: %+v", c)
	}

	delete(env, "CRL_DIR")
	env["OIDC_JWKS_URL"] = "keycloak"
	_, err = parse(get, []string{"sandbox-qtsp", "sandbox-access"})
	for _, name := range []string{"CRL_DIR", "OIDC_JWKS_URL", "PKCS11_PIN_SANDBOX_ACCESS"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("the error does not name %s: %v", name, err)
		}
	}
}
