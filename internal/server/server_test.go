package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ciphervault/mini-vault/internal/store"
)

const validToken = "drift-token-12345"

func newTestServer(t *testing.T, key []byte) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "secrets.json"), key)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return New(st, []string{validToken}, slog.New(slog.NewTextHandler(io.Discard, nil))), st, dir
}

func do(t *testing.T, h http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, r)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealth(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "GET", "/v1/sys/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if body["sealed"] != false || body["initialized"] != true {
		t.Fatalf("unexpected health body: %v", body)
	}
}

func TestReadRequiresToken(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/conn1", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestReadWrongToken(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/conn1", "wrong", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestReadMissingPath(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/missing", validToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestReadKV2Shape(t *testing.T) {
	s, st, _ := newTestServer(t, nil)
	if _, err := st.Put("secret/data/drift/conn1", map[string]string{
		"password": "s3cret",
		"username": "drift",
	}); err != nil {
		t.Fatalf("put: %v", err)
	}
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/conn1", validToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Data.Data["password"] != "s3cret" {
		t.Fatalf("password = %q, want s3cret", resp.Data.Data["password"])
	}
	if resp.Data.Metadata.Version != 1 {
		t.Fatalf("version = %d, want 1", resp.Data.Metadata.Version)
	}
}

func TestWriteThenRead(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "POST", "/v1/secret/data/drift/conn2", validToken,
		map[string]any{"data": map[string]any{"password": "p@ss", "port": 5432}})
	if rec.Code != http.StatusOK {
		t.Fatalf("write status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	rec = do(t, s.Handler(), "GET", "/v1/secret/data/drift/conn2", validToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read status = %d, want 200", rec.Code)
	}
	var resp struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Data.Data["password"] != "p@ss" {
		t.Fatalf("password = %q, want p@ss", resp.Data.Data["password"])
	}
	// Non-string field was stringified.
	if resp.Data.Data["port"] != "5432" {
		t.Fatalf("port = %q, want 5432", resp.Data.Data["port"])
	}
}

func TestDelete(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	do(t, s.Handler(), "POST", "/v1/secret/data/drift/conn3", validToken,
		map[string]any{"data": map[string]any{"password": "x"}})
	rec := do(t, s.Handler(), "DELETE", "/v1/secret/data/drift/conn3", validToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, want 200", rec.Code)
	}
	rec = do(t, s.Handler(), "GET", "/v1/secret/data/drift/conn3", validToken, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("read-after-delete status = %d, want 404", rec.Code)
	}
}

func TestPathValidation(t *testing.T) {
	cases := []struct {
		path string
		want error
	}{
		{"", errEmpty},
		{"secret/data/../etc", errTraversal},
		{"/secret/data/x", errSlash},
		{"secret/data/x/", errSlash},
		{"secret/data/x y", errCharset}, // space not allowed
		{"secret/data/drift/conn1", nil},
		{"secret/data/a.b-c_1", nil},
	}
	for _, c := range cases {
		got := ValidatePath(c.path)
		if got != c.want {
			t.Errorf("ValidatePath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestInvalidCharPathRejected(t *testing.T) {
	s, _, _ := newTestServer(t, nil)
	// Space is outside the allowed charset and is not cleaned by net/http.
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/bad%20name", validToken, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
}

func TestNoBodySecretLeak(t *testing.T) {
	// Sanity: error bodies must not echo the token or any secret payload.
	s, _, _ := newTestServer(t, nil)
	rec := do(t, s.Handler(), "GET", "/v1/secret/data/drift/x", validToken, nil)
	if strings.Contains(rec.Body.String(), validToken) {
		t.Fatalf("response body leaked token: %s", rec.Body.String())
	}
}

func TestRequestIDEchoedInBodyAndHeader(t *testing.T) {
	s, st, _ := newTestServer(t, nil)
	if _, err := st.Put("secret/data/drift/conn1", map[string]string{"password": "x"}); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// Client-supplied id is honored in the response body and header.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/secret/data/drift/conn1", nil)
	req.Header.Set("X-Vault-Token", validToken)
	req.Header.Set("X-Request-ID", "trace-abc")
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Request-ID"); got != "trace-abc" {
		t.Fatalf("X-Request-ID header = %q, want trace-abc", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["request_id"] != "trace-abc" {
		t.Fatalf("body request_id = %v, want trace-abc", body["request_id"])
	}

	// No inbound id -> server generates one and returns it.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/v1/secret/data/drift/conn1", nil)
	req2.Header.Set("X-Vault-Token", validToken)
	h.ServeHTTP(rec2, req2)
	gen := rec2.Header().Get("X-Request-ID")
	if gen == "" || gen == "trace-abc" {
		t.Fatalf("expected a generated request id, got %q", gen)
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
