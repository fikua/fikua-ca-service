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

	if c.Registrar != "" || c.TransparencyLog {
		t.Errorf("optional parts are on: %+v", c)
	}
	env["REGISTRAR_URL"], env["TRANSPARENCY_LOG"] = "https://registrar.test/", "1"
	if c, err := parse(get, []string{"sandbox-qtsp"}); err != nil || c.Registrar != "https://registrar.test" || !c.TransparencyLog {
		t.Errorf("config: %+v, %v", c, err)
	}

	delete(env, "CRL_DIR")
	env["TRANSPARENCY_LOG"] = "yes"
	env["OIDC_JWKS_URL"] = "keycloak"
	_, err = parse(get, []string{"sandbox-qtsp", "sandbox-access"})
	for _, name := range []string{"CRL_DIR", "OIDC_JWKS_URL", "PKCS11_PIN_SANDBOX_ACCESS", "TRANSPARENCY_LOG"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("the error does not name %s: %v", name, err)
		}
	}
}

func TestToken(t *testing.T) {
	t.Setenv("PKCS11_PIN_SANDBOX_QTSP", "1234")
	t.Setenv("PKCS11_LIBRARY", "")
	if library, pin, err := Token("sandbox-qtsp"); err != nil || pin != "1234" || library != libraryDefault {
		t.Errorf("%s %s %v", library, pin, err)
	}
	if _, _, err := Token("sandbox-access"); err == nil || !strings.Contains(err.Error(), "PKCS11_PIN_SANDBOX_ACCESS") {
		t.Errorf("error: %v", err)
	}
}

func TestListen(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	if Listen() != ":8080" {
		t.Error(Listen())
	}
	t.Setenv("LISTEN_ADDR", ":9000")
	if Listen() != ":9000" {
		t.Error(Listen())
	}
}
