// Package softhsm gives the tests SoftHSM2 tokens of their own.
package softhsm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// PIN of the test tokens.
const PIN = "1234"

// Setup makes one token per label, for the whole test process, and returns the
// library. SoftHSM2 reads its configuration once, so call it once per package,
// from TestMain, with the folder to keep the tokens in. An empty library means
// that SoftHSM2 is not installed.
func Setup(dir string, labels ...string) (string, error) {
	library := first("/usr/lib/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so")
	util := first("/usr/bin/softhsm2-util", "/opt/homebrew/bin/softhsm2-util", "/usr/local/bin/softhsm2-util")
	if library == "" || util == "" {
		return "", nil
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Setenv("SOFTHSM2_CONF", conf); err != nil {
		return "", err
	}
	for _, label := range labels {
		out, err := exec.Command(util, "--init-token", "--free", "--label", label, "--pin", PIN, "--so-pin", "5678").CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("softhsm2-util: %w: %s", err, out)
		}
	}
	return library, nil
}

// Require skips the test without SoftHSM2; in CI it fails, so the tests that
// matter most are never skipped in silence.
func Require(t *testing.T, library string) {
	t.Helper()
	if library != "" {
		return
	}
	if os.Getenv("CI") != "" {
		t.Fatal("SoftHSM2 is not installed")
	}
	t.Skip("SoftHSM2 is not installed")
}

func first(paths ...string) string {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}
