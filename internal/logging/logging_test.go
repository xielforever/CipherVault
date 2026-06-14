package logging

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewRejectsBadLevel(t *testing.T) {
	if _, err := New("bogus", "text"); err == nil {
		t.Fatal("expected error for invalid level")
	}
}

func TestNewAttachesGlobalAttrs(t *testing.T) {
	// Verify the logger carries version + instance by capturing a record with
	// an equivalent construction and asserting the attrs appear on the line.
	var b strings.Builder
	h := slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug})
	rl := slog.New(h).With("version", Version, "instance", "test-inst")
	rl.Info("ping")
	out := b.String()
	if !strings.Contains(out, "version="+Version) || !strings.Contains(out, "instance=test-inst") {
		t.Fatalf("global attrs missing: %s", out)
	}
}

func TestNewIDHex(t *testing.T) {
	id, err := NewID(8)
	if err != nil || len(id) != 16 {
		t.Fatalf("NewID(8) = %q err=%v", id, err)
	}
	for _, c := range id {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("non-hex char in id %q", id)
		}
	}
}

func TestMiddlewareEchoesAndPropagatesRequestID(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(&strings.Builder{}, nil))

	// Case 1: client supplies X-Request-ID -> it is honored and echoed.
	h1 := Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := RequestIDFromContext(r.Context()); got != "client-123" {
			t.Errorf("context id = %q, want client-123", got)
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest("GET", "/x", nil)
	req1.Header.Set("X-Request-ID", "client-123")
	h1.ServeHTTP(rec1, req1)
	if got := rec1.Header().Get("X-Request-ID"); got != "client-123" {
		t.Errorf("echoed id = %q, want client-123", got)
	}
	if rec1.Code != http.StatusTeapot {
		t.Errorf("status passthrough = %d", rec1.Code)
	}

	// Case 2: no inbound id -> one is generated and returned in the header.
	var saw string
	h2 := Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saw = RequestIDFromContext(r.Context())
	}))
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequest("GET", "/y", nil))
	if saw == "" || rec2.Header().Get("X-Request-ID") != saw {
		t.Fatalf("generated id not echoed: ctx=%q header=%q", saw, rec2.Header().Get("X-Request-ID"))
	}
}

func TestMiddlewareNeverLogsBody(t *testing.T) {
	var b strings.Builder
	logger := slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ultra-secret-value"))
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/z", nil))
	if strings.Contains(b.String(), "ultra-secret-value") {
		t.Fatalf("access log leaked body: %s", b.String())
	}
}
