# syntax=docker/dockerfile:1
# PKCS#11 needs cgo: the binary is linked to musl, and both stages are Alpine.
FROM golang:1.27-alpine AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/fikua-ca ./cmd/fikua-ca

FROM alpine:3.23
# SoftHSM2: the tokens that keep the CAs' keys (fikua-docs ADR 0024), with its
# library at /usr/lib/softhsm/libsofthsm2.so.
RUN apk upgrade --no-cache && apk add --no-cache softhsm \
# uid/gid 65532, the "nonroot" every Fikua image runs as (conv-deployment.md).
 && addgroup -S -g 65532 nonroot && adduser -S -u 65532 -G nonroot nonroot \
 && install -d -o nonroot -g nonroot -m 0700 /var/lib/softhsm/tokens \
 && install -d -o nonroot -g nonroot -m 0755 /var/lib/fikua-ca/crl
COPY --from=build /out/fikua-ca /usr/local/bin/fikua-ca
# The tokens (SoftHSM2's default folder): their files are the keys, encrypted
# with a key derived from the PIN. They go in the backup.
VOLUME /var/lib/softhsm/tokens
# The published CRLs; pki.fikua.com reads them.
VOLUME /var/lib/fikua-ca/crl
ENV CRL_DIR=/var/lib/fikua-ca/crl
USER nonroot
EXPOSE 8080
# GET /health (OBS-17, DEP-10).
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 CMD ["fikua-ca", "healthcheck"]
ENTRYPOINT ["fikua-ca"]
CMD ["serve"]
