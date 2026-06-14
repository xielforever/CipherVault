// Package logging owns the process-wide structured logger and the HTTP access
// logging middleware. It centralizes:
//
//   - global log attributes (build version, per-instance id) so every line is
//     identifiable in aggregated logs,
//   - per-request id propagation: an inbound X-Request-ID is honored, otherwise
//     one is generated; the id is echoed back in the X-Request-ID response
//     header, surfaced via context, and included in access logs and JSON bodies,
//   - a single access-log line per request (method/path/status/latency/bytes/
//     remote/request_id). Request and response bodies are never logged — they
//     carry secrets.
package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

// Version is the build identifier reported in startup logs and health output.
const Version = "mini-vault-1.0"

type ctxKey struct{}

// New builds the root logger writing to stdout. level is one of
// debug/info/warn/error (case-insensitive, "" defaults to info). format is
// "text" (default) or "json". The returned logger carries version and a
// per-process instance id so lines from multiple replicas are distinguishable.
func New(level, format string) (*slog.Logger, error) {
	lvl, err := parseLevel(level)
	if err != nil {
		return nil, err
	}
	instance, err := NewID(8) // 16 hex chars
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	if strings.EqualFold(format, "json") {
		h = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		h = slog.NewTextHandler(os.Stdout, opts)
	}
	return slog.New(h).With("version", Version, "instance", instance), nil
}

func parseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (want debug|info|warn|error)", s)
	}
}

// Middleware returns an http.Handler middleware that injects a request id and
// writes one access-log line per request. It wraps the ResponseWriter to
// capture status and response byte count.
func Middleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := strings.TrimSpace(r.Header.Get("X-Request-ID"))
			if id == "" {
				id, _ = NewID(8)
			}
			// Echo back so callers can correlate logs with responses.
			w.Header().Set("X-Request-ID", id)

			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r.WithContext(WithRequestID(r.Context(), id)))

			logger.Info("request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"latency_ms", time.Since(start).Milliseconds(),
				"bytes", rec.bytes,
				"remote", r.RemoteAddr,
				"request_id", id,
			)
		})
	}
}

// WithRequestID stores id in ctx for downstream handlers and response writers.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// RequestIDFromContext returns the per-request id, or "" if unset. Used by
// response helpers to stamp request_id into JSON bodies.
func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKey{}).(string)
	return v
}

// NewID returns nBytes of crypto-random data as lowercase hex.
func NewID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// statusRecorder captures the response status code and byte count for access
// logging without buffering the body.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wrote {
		return
	}
	r.status = code
	r.wrote = true
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.wrote = true
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}
