package telemetry_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/fikua/fikua-ca-service/internal/telemetry"
)

func TestSetupWithoutCollectorOnlyLogsToStdout(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	shutdown, err := telemetry.Setup(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSetupWithCollectorShutsDown(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	shutdown, err := telemetry.Setup(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	// Logs go to stdout and to OTLP (fanout), with the trace inside a span.
	ctx, span := otel.Tracer("test").Start(context.Background(), "request")
	logger := slog.Default().With("component", "test").WithGroup("g")
	logger.InfoContext(ctx, "inside a span", "k", "v")
	slog.DebugContext(ctx, "below the default level")
	span.End()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = shutdown(ctx)
}

func TestHTTPHandlerServes(t *testing.T) {
	h := telemetry.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, p := range []string{"/x", "/health"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 204 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}
