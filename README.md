# Fikua CA

The online certification authority of Fikua Trust: it issues, revokes and publishes the CRLs of the simulated providers `sandbox-qtsp` and `sandbox-access`. The decision is [ADR 0024](https://github.com/fikua/fikua-docs/blob/main/docs/infra/07_architecture_principles/adrs/0024-online-certification-authority.md).

> **Sandbox project.** Fikua is not a trust service provider. Every certificate carries `(TEST)` and is worth nothing outside the test environment.

## State

There is no service to run yet: only its core, as packages with tests.

| Package | What | State |
| --- | --- | --- |
| `internal/token` | The issuing CAs' keys in a PKCS#11 token: generate, import once, sign | Done |
| `internal/ca` | The five certificate profiles, issuance from a CSR, CRLs | Done |
| Register | Every certificate, its state and who approved it (PostgreSQL, schema `pki`) | To do |
| API | Issue, revoke and read the register, for the group `pki-operators`; audit events | To do |
| CRLs | Every 24 hours and on each revocation, to the volume of `pki.fikua.com` | To do |
| Image and deployment | `fikua-platform-iac` | To do |

## Design

- **The CSR only gives the key.** The CA sets the subject and every extension. Only EC P-256 keys.
- **Same certificates as `pki.sh`.** `internal/ca/testdata` has one certificate of each profile, issued by `pki/pki.sh` of `fikua-platform-iac` with throwaway CAs. A test compares the subject and every extension byte by byte.
- **PKCS#11 with `github.com/miekg/pkcs11`**, directly. `crypto11` has no import of a private key, which the one-time import needs. It requires cgo, so the image is not static.
- **One session per token.** Signatures wait for each other. A CA signs a few certificates a day.
- **A certificate starts one second before it is issued**, so its CRL is always later. The EU DSS validator does not accept an older CRL.
- **A CRL has every revoked certificate of its CA**, also the expired ones.

## Development

Go, a C compiler, SoftHSM2 and OpenSSL 3 (`brew install softhsm openssl@3`, or `apt-get install softhsm2`). Without SoftHSM2 its tests are skipped; in CI they fail.

```bash
go test -race ./...
pre-commit install
```

## License

Proprietary, source available: see [LICENSE](LICENSE). Licensing: hola@fikua.com.
