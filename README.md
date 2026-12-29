# Fikua CA

The online certification authority of Fikua Trust: it issues, revokes and publishes the CRLs of the simulated providers `sandbox-qtsp` and `sandbox-access`. The decision is [ADR 0024](https://github.com/fikua/fikua-docs/blob/main/docs/infra/07_architecture_principles/adrs/0024-online-certification-authority.md).

> **Sandbox project.** Fikua is not a trust service provider. Every certificate carries `(TEST)` and is worth nothing outside the test environment.

## State

Sandbox · running for the test environments of Fikua Ohvea and other systems. What anyone can see: [trust.fikua.com](https://trust.fikua.com/en/).

| Package | What | State |
| --- | --- | --- |
| `internal/token` | The issuing CAs' keys in a PKCS#11 token: generate, import once, sign | Done |
| `internal/ca` | The five certificate profiles, issuance from a CSR, CRLs | Done |
| `internal/register` | Every certificate, its state and who approved it, and the CRL numbers (PostgreSQL, schema `pki`) | Done |
| `internal/pkifolder` | The register of `pki.sh`, read from its files for the import | Done |
| `internal/service` | Issue, revoke, and the CRLs: every 24 hours and on each revocation, to the volume of `pki.fikua.com` | Done |
| `internal/registrar` | Reads the national register of relying parties: an access certificate can name one of its services | Done |
| `internal/ctlog` | The transparency log of the access certificates of Ohvea, with the structures of RFC 6962 | Done |
| `internal/api`, `internal/auth`, `internal/audit` | The API for the group `pki-operators`, with its audit events | Done |
| `Dockerfile` | `ghcr.io/fikua/fikua-ca-service`, with SoftHSM2, for `linux/amd64` | Done |
| Deployment | `projects/fikua-ca-service` in `fikua-platform-iac` | Done |

## Design

- **The CSR only gives the key.** The CA sets the subject and every extension. Only EC P-256 keys.
- **Only invented persons.** A person's document must be DNI `99999999R` or `00000000T`, NIE `X0000000T`, a passport that starts with `TEST`, or one of `TEST_DOCUMENTS`. Any other is refused, and neither the answer nor the logs repeat it. The same for the DNI, NIE or personal NIF (K, L or M) in an entity's identifier, in a name, in the unit or in the holder. Nothing can check that a name is invented: the operator must.
- **Same certificates as `pki.sh`.** `internal/ca/testdata` has one certificate of each profile, issued by `pki/pki.sh` of `fikua-platform-iac` with throwaway CAs. A test compares the subject and every extension byte by byte.
- **PKCS#11 with `github.com/miekg/pkcs11`**, directly. `crypto11` has no import of a private key, which the one-time import needs. It requires cgo, so the image is not static.
- **One session per token.** Signatures wait for each other. A CA signs a few certificates a day.
- **A certificate starts one second before it is issued**, so its CRL is always later. The EU DSS validator does not accept an older CRL.
- **A CRL has every revoked certificate of its CA**, also the expired ones.

- **The register is written before a certificate leaves the service.** The CRL number, the CRL and its revoked certificates are one transaction: if the signature fails, the number is not used.
- **Nothing deletes an entry.** The register keeps each one at least 7 years after it expires (EN 319 411-1, OVR-6.4.6-01).
- **The roots are in the register, but only their operator uses them**, offline. The service refuses to revoke or to sign a CRL for them.
- **Migrations are in the binary** and run when it opens the register. The tables have no schema in their names: the role's `search_path` gives it.

- **A revocation stays even if its CRL fails.** The answer says `crl_published: false`, and the service tries again within 10 minutes.
- **One instance only.** A second one could publish an older CRL over a later one.

## API

For the console's backend, on the internal network only. Every request needs an access token of the team's Keycloak realm with the group `pki-operators`. Errors are `{"error": "<code>", "error_description": "<text>"}`.

| Operation | What |
| --- | --- |
| `GET /admin/v1/me` | Who the token is |
| `GET /admin/v1/authorities` | The CAs, what each one issues, and its last CRL |
| `GET /admin/v1/test-documents` | The documents of persons that a certificate can have |
| `GET /admin/v1/certificates` | The register, the newest first |
| `GET /admin/v1/certificates/{id}` | One certificate, with its PEM and its chain. `id` is its SHA-256 |
| `POST /admin/v1/certificates` | Issue from a CSR. The profile and the environment choose the CA |
| `POST /admin/v1/certificates/{id}/revocation` | Revoke, with a `reason`, and publish the new CRL |
| `GET /health` | Without a token: the database and the age of the CRLs |

The body of an issuance has `profile`, `csr` (PEM) and the data of the profile:

| Profile | Data |
| --- | --- |
| `person` | `person`: `given_name`, `surname`, and `national_id` or `passport` with `passport_country` |
| `person_corporate` | The same, and `person.entity`: `name`, `id` |
| `seal`, `wallet` | `holder`, `legal`: `country`, `entity`, `unit`, `common_name`; optional `environment` |
| `access` | `environment`, `holder`, `legal`, and `contact`: `host`, `uris`, `emails`; optional `service`: its address in the national register |

The catalogue of audit events is in [`internal/audit`](internal/audit/audit.go).

## Configuration

`fikua-ca serve` does not start if a value is missing, a PIN is wrong, or an issuing CA of the register has no key in its token.

| Variable | What | Default |
| --- | --- | --- |
| `DATABASE_URL` | PostgreSQL, role `pki` | |
| `PKCS11_PIN_SANDBOX_QTSP`, `PKCS11_PIN_SANDBOX_ACCESS` | User PIN of each provider's token. The token's label is the provider; the key's label is the CA's folder | |
| `PKCS11_LIBRARY` | The PKCS#11 library | `/usr/lib/softhsm/libsofthsm2.so` |
| `OIDC_ISSUER`, `OIDC_JWKS_URL`, `OIDC_AUDIENCE` | The tokens that the API accepts | |
| `OIDC_GROUP` | The administrators' group | `pki-operators` |
| `CRL_DIR` | Where the CRLs are written: `<provider>/<CA>.crl` | |
| `PKI_PUBLIC_URL` | Where they are published: `http://pki.fikua.com`, without TLS. It is in every certificate | |
| `TEST_DOCUMENTS` | Optional. Documents of test persons, authorised besides the ones always allowed: `IDCES-<DNI or NIE>` or `PAS<country>-<number>`, separated by commas | |
| `REGISTRAR_URL` | Optional. The national register of relying parties, without a final slash. Without it no certificate can name a service | |
| `TRANSPARENCY_LOG` | Optional. `1` puts the access certificates of the environment `ohvea` in the log. Its key must exist | `0` |
| `LISTEN_ADDR` | Address of the API | `:8080` |
| `OTEL_*` | Telemetry ([convention](https://github.com/fikua/fikua-docs/blob/main/docs/infra/06_design_principles/conv-observability.md)) | Off |

At its first start the service signs every CRL older than 24 hours. From then on, `pki.sh` must not issue from these CAs.

## Access certificates of Ohvea

Both parts are optional. Without them, and in the other environments, an access certificate does not change.

**The service in the register.** ETSI TS 119 411-8 has no field for the identifier of the service, which the ARF 3.0 asks for (Reg_33). The certificate has these data:

| Data of the register | Field |
| --- | --- |
| Legal name and identifier of the entity | `organizationName`, `organizationIdentifier` |
| Trade name of the service | `commonName` |
| Identifier of the service, and which register has it | A URI of `subjectAltName`: `<register>/wrp/<entity>/services/<service>` |

The CA asks the register before it issues. It refuses a service that is not active, or a name that is not the same. Every 10 minutes it asks again, and it revokes the certificates of a suspended or revoked service (`privilegeWithdrawn`). In the register of certificates, who approved that revocation is `registrar`. A register that does not answer, or that does not have the service, revokes nothing.

**The transparency log.** Before the CA signs a certificate, the log keeps it and signs a timestamp, which goes in the certificate (extension `1.3.6.1.4.1.11129.2.4.2`). `CRL_DIR/transparency-log.json` has every entry and the signed tree. It also says which certificate each entry became. An access certificate with a timestamp that is not in the log is an error in the service's log.

The log is a part of the CA, with its own key: it shows how the check works, but it is not independent. It does not have the HTTP API of RFC 6962. Create the key once; the command prints the public key that the wallets need:

```bash
PKCS11_PIN_SANDBOX_ACCESS=… fikua-ca create-log-key
```

## Import of the register

```bash
fikua-ca check-register <pki folder>                      # reads and cross-checks; no database
DATABASE_URL=postgres://… fikua-ca import-register <pki folder>
```

The folder is `pki/` of `fikua-platform-iac`. The certificates, `index.txt`, `issued.tsv`, `crlnumber` and the last CRL of each CA must agree, or nothing is imported. The files do not say who approved a certificate, so the register has `pki.sh` there.

The import can run again while `pki.sh` still issues: it adds what is new. Once the service issues, revokes or signs a CRL, the folder is behind and the import is refused.

## Import of the CAs' keys

Once for each issuing CA, after the register. The provider's token must exist. The key comes on the standard input, as PEM, and is never written outside the token.

```bash
softhsm2-util --init-token --free --label sandbox-qtsp --pin … --so-pin …
… | DATABASE_URL=… PKCS11_PIN_SANDBOX_QTSP=… fikua-ca import-key sandbox-qtsp/ca-seals
```

`import-key` refuses a key that is not the one of the CA's certificate in the register. After the import it signs a test CRL and verifies it; that CRL is not kept. The steps in production are in `projects/fikua-ca-service` of `fikua-platform-iac`.

## Image

| Folder | What |
| --- | --- |
| `/var/lib/softhsm/tokens` | The tokens. **Their files are the CAs' keys**, encrypted with the PIN: back them up |
| `/var/lib/fikua-ca/crl` | The published CRLs. The service writes them again if they are lost |

It runs as uid 65532 and needs one `softhsm2-util --init-token` per provider. `fikua-ca healthcheck` is its health check.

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
