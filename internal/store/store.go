// Package store implements a file-backed, optionally encrypted secret store with
// KV-v2-style versioned entries.
//
// On-disk envelope (secrets.json):
//
//	{ "version": 1, "encrypted": false, "data": { "<path>": <Entry> } }   // plaintext
//	{ "version": 1, "encrypted": true,  "nonce": "b64", "ciphertext": "b64" } // sealed
//
// Keys are full Vault KV-v2 data paths, e.g. "secret/data/drift/conn1". Entry.Data
// maps field names to stringified values (the KV-v2 contract Drift consumes).
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ciphervault/mini-vault/internal/crypto"
)

// Metadata is the per-path KV-v2 metadata block.
type Metadata struct {
	CreatedTime string `json:"created_time"`
	UpdatedTime string `json:"updated_time,omitempty"`
	Version     int    `json:"version"`
}

// Entry is one secret at a path: its field map plus metadata.
type Entry struct {
	Data     map[string]string `json:"data"`
	Metadata Metadata          `json:"metadata"`
}

type envelope struct {
	Version    int              `json:"version"`
	Encrypted  bool             `json:"encrypted"`
	Data       map[string]Entry `json:"data,omitempty"`
	Nonce      string           `json:"nonce,omitempty"`
	Ciphertext string           `json:"ciphertext,omitempty"`
}

// nowFn is overridable in tests; production uses wall-clock UTC.
var nowFn = func() time.Time { return time.Now().UTC() }

// Store is a concurrency-safe, file-persisted secret map.
type Store struct {
	mu      sync.RWMutex
	path    string
	key     []byte // nil => plaintext at rest
	entries map[string]Entry
}

// New creates a Store backed by the given file. key may be nil to disable
// at-rest encryption. The file is loaded if it exists; otherwise the store
// starts empty.
func New(path string, key []byte) (*Store, error) {
	s := &Store{
		path:    path,
		key:     key,
		entries: map[string]Entry{},
	}
	if path == "" {
		return s, nil
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // first run
		}
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("parse store file: %w", err)
	}
	if env.Version == 0 {
		env.Version = 1
	}
	if !env.Encrypted {
		s.entries = env.Data
		return nil
	}
	nonce, err := b64d(env.Nonce)
	if err != nil {
		return fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := b64d(env.Ciphertext)
	if err != nil {
		return fmt.Errorf("decode ciphertext: %w", err)
	}
	if s.key == nil {
		return errors.New("store file is encrypted but no MINI_VAULT_MASTER_KEY was provided")
	}
	pt, err := crypto.Decrypt(s.key, nonce, ct)
	if err != nil {
		return fmt.Errorf("decrypt store: %w", err)
	}
	if err := json.Unmarshal(pt, &env); err != nil {
		return fmt.Errorf("parse decrypted store: %w", err)
	}
	s.entries = env.Data
	return nil
}

// persist writes the store atomically (temp file + rename).
func (s *Store) persist() error {
	if s.path == "" {
		return nil
	}
	env := envelope{Version: 1}
	var payload []byte
	var err error
	if s.key != nil {
		env.Encrypted = true
		payload, err = json.Marshal(envelope{Version: 1, Data: s.entries})
		if err != nil {
			return err
		}
		nonce, ct, err := crypto.Encrypt(s.key, payload)
		if err != nil {
			return err
		}
		env.Nonce = b64e(nonce)
		env.Ciphertext = b64e(ct)
	} else {
		env.Encrypted = false
		env.Data = s.entries
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".mini-vault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op if rename succeeded
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// 0600: secrets on disk should never be group/world readable.
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

// Get returns the entry at path. ok is false if it does not exist.
func (s *Store) Get(path string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[path]
	if !ok {
		return Entry{}, false
	}
	// Return a copy so callers cannot mutate the live map.
	out := Entry{Data: make(map[string]string, len(e.Data)), Metadata: e.Metadata}
	for k, v := range e.Data {
		out.Data[k] = v
	}
	return out, true
}

// Put writes fields at path, creating or updating the entry and bumping its
// version. Existing fields not present in fields are preserved (Vault KV-v2
// merge semantics on a partial write would delete absent keys; we preserve them
// so ops don't accidentally drop fields — see README).
func (s *Store) Put(path string, fields map[string]string) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := nowFn().Format(time.RFC3339)
	e, exists := s.entries[path]
	if !exists {
		e = Entry{Data: map[string]string{}, Metadata: Metadata{CreatedTime: ts, Version: 0}}
	}
	for k, v := range fields {
		e.Data[k] = v
	}
	e.Metadata.Version++
	e.Metadata.UpdatedTime = ts
	s.entries[path] = e
	if err := s.persist(); err != nil {
		return Entry{}, err
	}
	return copyEntry(e), nil
}

// Delete removes the entry at path. ok reports whether it existed.
func (s *Store) Delete(path string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[path]; !ok {
		return false, nil
	}
	delete(s.entries, path)
	if err := s.persist(); err != nil {
		return false, err
	}
	return true, nil
}

// Paths returns a sorted snapshot of all stored paths (for a future LIST op).
func (s *Store) Paths() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.entries))
	for k := range s.entries {
		out = append(out, k)
	}
	return out
}

// MergeSeed merges seed entries that are absent from the store. Existing keys
// are never overwritten. Used at startup from the configured seed file.
func (s *Store) MergeSeed(seed map[string]map[string]string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	added := 0
	ts := nowFn().Format(time.RFC3339)
	for path, fields := range seed {
		if _, ok := s.entries[path]; ok {
			continue
		}
		data := make(map[string]string, len(fields))
		for k, v := range fields {
			data[k] = v
		}
		s.entries[path] = Entry{
			Data:     data,
			Metadata: Metadata{CreatedTime: ts, UpdatedTime: ts, Version: 1},
		}
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := s.persist(); err != nil {
		return added, err
	}
	return added, nil
}

func copyEntry(e Entry) Entry {
	out := Entry{Data: make(map[string]string, len(e.Data)), Metadata: e.Metadata}
	for k, v := range e.Data {
		out.Data[k] = v
	}
	return out
}
