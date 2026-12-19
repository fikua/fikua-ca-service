// Package audit emits the audit events of the CA and counts its business
// operations (Fikua observability convention, OBS-09 and OBS-12).
//
// An audit event is an OpenTelemetry log record with event.domain = audit, a
// name from the catalogue below and only the attributes the catalogue lists.
// The platform Collector archives it for five years in a locked bucket, where
// nothing can be corrected: an event or attribute is added here only after the
// catalogue has been reviewed (2026-12-19, Oriol Canadés).
//
//	event.name            when                                         attributes
//	certificate.issued    a certificate was issued and registered      admin.id, ca.id, certificate.serial, certificate.profile, csr.sha256
//	certificate.revoked   a certificate was revoked                    admin.id, ca.id, certificate.serial, reason
//	crl.issued            a CA's CRL was signed and registered         ca.id, crl.number, crl.entries
//	auth.rejected         a token or its group was refused             reason, admin.id (only of a valid token)
//
// admin.id is the subject of the administrator's token, a pseudonym. csr.sha256
// ties the event to the request, as fikua-docs ADR 0024, section 4, asks: a CSR
// has a public key and no personal data. Never a certificate's subject nor the
// holder of its key: a test person's has their identifier.
//
// Events are emitted after the action is committed. Emission never fails the
// caller: the SDK drops what it cannot export.
package audit

import (
	"context"
	"encoding/hex"
	"math/big"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/metric"

	"github.com/fikua/fikua-ca-service/internal/ca"
)

const scope = "fikua-ca/audit"

const (
	adminID = attribute.Key("admin.id")
	caID    = attribute.Key("ca.id")
)

// Reason of auth.rejected.
type Reason string

// The closed list of reasons.
const (
	InvalidToken Reason = "invalid_token"
	NotInGroup   Reason = "not_in_group"
)

func emit(ctx context.Context, name string, attributes ...attribute.KeyValue) {
	var r log.Record
	r.SetSeverity(log.SeverityInfo)
	r.SetSeverityText("INFO")
	r.SetBody(attribute.StringValue(name))
	r.AddAttributes(attribute.String("event.domain", "audit"), attribute.String("event.name", name))
	r.AddAttributes(attributes...)
	global.GetLoggerProvider().Logger(scope).Emit(ctx, r)
}

// CertificateIssued, and the functions below, are the catalogue: one per event.
func CertificateIssued(ctx context.Context, admin, authority, serial string, profile ca.Profile, csr []byte) {
	emit(ctx, "certificate.issued",
		adminID.String(admin),
		caID.String(authority),
		attribute.String("certificate.serial", serial),
		attribute.String("certificate.profile", string(profile)),
		attribute.String("csr.sha256", hex.EncodeToString(csr)))
}

func CertificateRevoked(ctx context.Context, admin, authority, serial string, reason ca.Reason) {
	emit(ctx, "certificate.revoked",
		adminID.String(admin),
		caID.String(authority),
		attribute.String("certificate.serial", serial),
		attribute.String("reason", string(reason)))
}

func CRLIssued(ctx context.Context, authority string, number *big.Int, entries int) {
	emit(ctx, "crl.issued",
		caID.String(authority),
		attribute.String("crl.number", number.String()),
		attribute.Int("crl.entries", entries))
}

func AuthRejected(ctx context.Context, reason Reason, admin string) {
	attributes := []attribute.KeyValue{attribute.String("reason", string(reason))}
	if admin != "" {
		attributes = append(attributes, adminID.String(admin))
	}
	emit(ctx, "auth.rejected", attributes...)
	Count(ctx, "request.authenticate", "rejected", string(reason))
}

// The provider that telemetry installs at start.
var counter = sync.OnceValue(func() metric.Int64Counter {
	c, _ := otel.GetMeterProvider().Meter(scope).Int64Counter("pki.business.operations",
		metric.WithDescription("Business operations of the CA, by operation and outcome"),
		metric.WithUnit("{operation}"))
	return c
})

// Count adds one business operation (OBS-09): outcome is success, rejected or
// error; errorType is empty for a success.
func Count(ctx context.Context, operation, outcome, errorType string) {
	attributes := []attribute.KeyValue{attribute.String("operation", operation), attribute.String("outcome", outcome)}
	if errorType != "" {
		attributes = append(attributes, attribute.String("error.type", errorType))
	}
	counter().Add(ctx, 1, metric.WithAttributes(attributes...))
}
