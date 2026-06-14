package store

import (
	"crypto/rand"
	"path/filepath"
	"testing"
)

func TestPutGetDeleteRoundTrip(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "secrets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("secret/data/a", map[string]string{"password": "x"}); err != nil {
		t.Fatal(err)
	}
	e, ok := s.Get("secret/data/a")
	if !ok || e.Data["password"] != "x" {
		t.Fatalf("get = %+v ok=%v", e, ok)
	}
	if e.Metadata.Version != 1 {
		t.Fatalf("version = %d, want 1", e.Metadata.Version)
	}
	// Update bumps version.
	if _, err := s.Put("secret/data/a", map[string]string{"password": "y"}); err != nil {
		t.Fatal(err)
	}
	e, _ = s.Get("secret/data/a")
	if e.Metadata.Version != 2 || e.Data["password"] != "y" {
		t.Fatalf("after update = %+v", e)
	}
	del, err := s.Delete("secret/data/a")
	if err != nil || !del {
		t.Fatalf("delete = %v err=%v", del, err)
	}
	if _, ok := s.Get("secret/data/a"); ok {
		t.Fatal("entry still present after delete")
	}
}

func TestPersistenceAcrossInstances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.json")
	s1, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Put("secret/data/p", map[string]string{"password": "persisted"}); err != nil {
		t.Fatal(err)
	}

	s2, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s2.Get("secret/data/p")
	if !ok || e.Data["password"] != "persisted" {
		t.Fatalf("entry not restored: %+v ok=%v", e, ok)
	}
}

func TestEncryptedStoreRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "secrets.json")

	s1, err := New(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Put("secret/data/enc", map[string]string{"password": "enc-val"}); err != nil {
		t.Fatal(err)
	}

	// Reopen with the key: entry must decrypt.
	s2, err := New(path, key)
	if err != nil {
		t.Fatalf("reopen encrypted store: %v", err)
	}
	e, ok := s2.Get("secret/data/enc")
	if !ok || e.Data["password"] != "enc-val" {
		t.Fatalf("decrypted entry wrong: %+v ok=%v", e, ok)
	}

	// Reopening an encrypted store without the key must error.
	if _, err := New(path, nil); err == nil {
		t.Fatal("expected error reopening encrypted store without key")
	}
}

func TestMergeSeedSkipsExisting(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "secrets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := map[string]map[string]string{
		"secret/data/a": {"password": "seed"},
		"secret/data/b": {"password": "seed-b"},
	}
	if n, err := s.MergeSeed(seed); err != nil || n != 2 {
		t.Fatalf("first merge = %v err=%v", n, err)
	}
	// Second merge adds nothing because both keys exist.
	if n, err := s.MergeSeed(seed); err != nil || n != 0 {
		t.Fatalf("second merge = %v err=%v", n, err)
	}
}
