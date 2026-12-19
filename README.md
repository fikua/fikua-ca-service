# Fikua CA

The online certification authority of Fikua Trust: it issues, revokes and publishes the CRLs of the simulated providers `sandbox-qtsp` and `sandbox-access`. The decision is [ADR 0024](https://github.com/fikua/fikua-docs/blob/main/docs/infra/07_architecture_principles/adrs/0024-online-certification-authority.md).

> **Sandbox project.** Fikua is not a trust service provider. Every certificate carries `(TEST)` and is worth nothing outside the test environment.

## State

There is no service to run yet: only its core, as packages with tests, and the command that imports the register.

| Package | What | State |
| --- | --- | --- |
| `internal/token` | The issuing CAs' keys in a PKCS#11 token: generate, import once, sign | Done |
| `internal/ca` | The five certificate profiles, issuance from a CSR, CRLs | Done |
| `internal/register` | Every certificate, its state and who approved it, and the CRL numbers (PostgreSQL, schema `pki`) | Done |
| `internal/pkifolder` | The register of `pki.sh`, read from its files for the import | Done |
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

- **The register is written before a certificate leaves the service.** The CRL number, the CRL and its revoked certificates are one transaction: if the signature fails, the number is not used.
- **Nothing deletes an entry.** The register keeps each one at least 7 years after it expires (EN 319 411-1, OVR-6.4.6-01).
- **The roots are in the register, but only their operator uses them**, offline. The service refuses to revoke or to sign a CRL for them.
- **Migrations are in the binary** and run when it opens the register. The tables have no schema in their names: the role's `search_path` gives it.

## Import of the register

```bash
fikua-ca check-register <pki folder>                      # reads and cross-checks; no database
DATABASE_URL=postgres://… fikua-ca import-register <pki folder>
```

The folder is `pki/` of `fikua-platform-iac`. The certificates, `index.txt`, `issued.tsv`, `crlnumber` and the last CRL of each CA must agree, or nothing is imported. The files do not say who approved a certificate, so the register has `pki.sh` there.

The import can run again while `pki.sh` still issues: it adds what is new. Once the service issues, revokes or signs a CRL, the folder is behind and the import is refused.

## Development

Go, a C compiler, SoftHSM2 and OpenSSL 3 (`brew install softhsm openssl@3`, or `apt-get install softhsm2`). Without SoftHSM2 its tests are skipped; in CI they fail. The tests of the register need a PostgreSQL in `TEST_DATABASE_URL`, with the same rule.

```bash
docker run -d --rm --name ca-pg -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=test postgres:17-alpine
export TEST_DATABASE_URL="postgres://postgres:test@127.0.0.1:5432/postgres?sslmode=disable"
go test -race ./...
pre-commit install
```

## License

Proprietary, source available: see [LICENSE](LICENSE). Licensing: hola@fikua.com.
