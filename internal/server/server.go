// Package server implements the minimal Vault-compatible HTTP surface Drift needs:
//
//	GET    /v1/sys/health                 -> 200 (liveness, unauthenticated)
//	GET    /v1/secret/data/{path...}      -> KV-v2 read (token-gated)
//	POST   /v1/secret/data/{path...}      -> KV-v2 write (management API)
//	DELETE /v1/secret/data/{path...}      -> KV-v2 delete (management API)
//
// It deliberately does not implement auth methods, leases, seal/unseal, or any
// secret engine other than KV-v2. See the project README and the Out-of-Scope notes.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/ciphervault/mini-vault/internal/logging"
	"github.com/ciphervault/mini-vault/internal/store"
)

// Server wires the store, accepted tokens, and logger into an http.Handler.
type Server struct {
	store  *store.Store
	tokens [][]byte
	logger *slog.Logger
}

// New builds a Server. tokens is the set of accepted X-Vault-Token values.
func New(s *store.Store, tokens []string, logger *slog.Logger) *Server {
	toks := make([][]byte, 0, len(tokens))
	for _, t := range tokens {
		toks = append(toks, []byte(t))
	}
	return &Server{store: s, tokens: toks, logger: logger}
}

// Handler returns the configured http.Handler, wrapped with request-id + access
// logging middleware from the logging package.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", s.health)
	mux.HandleFunc("GET /v1/secret/data/{path...}", s.auth(s.readSecret))
	mux.HandleFunc("POST /v1/secret/data/{path...}", s.auth(s.writeSecret))
	mux.HandleFunc("DELETE /v1/secret/data/{path...}", s.auth(s.deleteSecret))
	return logging.Middleware(s.logger)(mux)
}

// health responds 200 with a Vault-ish body. Drift treats 200/429/472/473 as UP;
// we always return 200. No token required so probes work without credentials.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{
		"initialized": true,
		"sealed":      false,
		"standby":     false,
		"version":     logging.Version,
	})
}

// readSecret serves GET /v1/secret/data/{path...}.
//
// The {path...} wildcard is the part after secret/data/, so the logical Vault
// path is "secret/data/" + pathValue. Response is the KV-v2 read shape Drift
// parses: {"data": {"data": {...}, "metadata": {...}}}.
func (s *Server) readSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := resolvePath(w, r)
	if !ok {
		return
	}
	entry, exists := s.store.Get(path)
	if !exists {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"lease_id":       "",
		"lease_duration": 0,
		"renewable":      false,
		"data": map[string]any{
			"data":     entry.Data,
			"metadata": entry.Metadata,
		},
	})
}

// writeSecret serves POST /v1/secret/data/{path...}. Accepts the Vault KV-v2
// write body {"data": {...}} or a bare field object for convenience. Non-string
// values are stringified (KV-v2 contract requires string field values).
func (s *Server) writeSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := resolvePath(w, r)
	if !ok {
		return
	}
	var body map[string]any
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	rawFields, ok := body["data"].(map[string]any)
	if !ok {
		// Allow a bare field object too, so `curl -d '{"password":"x"}'` works.
		rawFields = body
	}
	if len(rawFields) == 0 {
		writeError(w, r, http.StatusBadRequest, "no fields supplied (expected a \"data\" object)")
		return
	}
	entry, err := s.store.Put(path, stringifyFields(rawFields))
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"data": map[string]any{
			"created_time":  entry.Metadata.CreatedTime,
			"deletion_time": "",
			"destroyed":     false,
			"version":       entry.Metadata.Version,
		},
	})
}

// deleteSecret serves DELETE /v1/secret/data/{path...}.
func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := resolvePath(w, r)
	if !ok {
		return
	}
	existed, err := s.store.Delete(path)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if !existed {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"data":           map[string]any{"deleted": true},
		"lease_duration": 0,
	})
}

// auth gates a handler behind a constant-time X-Vault-Token check.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		provided := []byte(r.Header.Get("X-Vault-Token"))
		matched := false
		for _, t := range s.tokens {
			// Constant-time compare; equal length only (length leak is acceptable for tokens).
			if subtle.ConstantTimeCompare(provided, t) == 1 {
				matched = true
				break
			}
		}
		if !matched {
			writeError(w, r, http.StatusForbidden, "permission denied")
			return
		}
		next(w, r)
	}
}

// pathPattern allows [a-zA-Z0-9_/.-]. "..", and leading/trailing slashes are
// rejected separately. This blocks directory traversal and keeps keys filesystem-safe.
var pathPattern = regexp.MustCompile(`^[a-zA-Z0-9_/.-]+$`)

// resolvePath extracts and validates the logical KV-v2 path from the request,
// writing a 400 and returning ok=false on failure.
func resolvePath(w http.ResponseWriter, r *http.Request) (string, bool) {
	pv := r.PathValue("path")
	full := "secret/data/" + pv
	if err := ValidatePath(full); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return "", false
	}
	return full, true
}

// ValidatePath enforces the key charset and traversal rules. Exported for tests.
func ValidatePath(p string) error {
	if p == "" {
		return errEmpty
	}
	if strings.Contains(p, "..") {
		return errTraversal
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return errSlash
	}
	if !pathPattern.MatchString(p) {
		return errCharset
	}
	return nil
}

// writeJSON serializes v as JSON, stamping the per-request request_id into the
// body when v is a map (Vault responses and our error envelope both are).
func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	if m, ok := v.(map[string]any); ok {
		if id := logging.RequestIDFromContext(r.Context()); id != "" {
			m["request_id"] = id
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError emits a Vault-style {"errors":["..."]} body.
func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	writeJSON(w, r, status, map[string]any{"errors": []string{msg}})
}

func decodeJSON(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}
