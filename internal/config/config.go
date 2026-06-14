// Package config loads mini-vault configuration from environment variables.
//
// All knobs are env-driven on purpose: a single binary with no config file keeps
// deployments (dev container, systemd unit) trivial. See README for the full list.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds all runtime configuration for a mini-vault process.
type Config struct {
	// ListenAddr is the host:port to bind. Defaults to 127.0.0.1:8200 so the
	// service is loopback-only unless an operator explicitly widens it.
	ListenAddr string

	// Tokens are the accepted values for the X-Vault-Token header. Required.
	// Compared in constant time per request.
	Tokens []string

	// StorePath is the (optionally) encrypted JSON store file. Defaults to secrets.json.
	StorePath string

	// SeedPath is an optional plaintext JSON file merged into the store on first run.
	SeedPath string

	// SeedForce, when true, merges the seed on every start (existing keys are NOT
	// overwritten). When false (default), the seed is only applied if the store
	// file does not yet exist.
	SeedForce bool

	// MasterKey is the 32-byte AES-256 key for at-rest encryption. Nil means
	// store the secrets file in plaintext (dev only). Sourced from
	// MINI_VAULT_MASTER_KEY as hex or base64.
	MasterKey []byte

	// TLS enables HTTPS. Requires TLSCert and TLSKey.
	TLS     bool
	TLSCert string
	TLSKey  string

	// LogLevel controls slog verbosity: debug, info, warn, error. Defaults to info.
	LogLevel string

	// LogFormat is "text" (default) or "json" for structured log aggregation.
	LogFormat string
}

// Load reads configuration from the environment and validates it.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr: envStr("MINI_VAULT_ADDR", "127.0.0.1:8200"),
		StorePath:  envStr("MINI_VAULT_STORE", "secrets.json"),
		SeedPath:   envStr("MINI_VAULT_SEED", ""),
		SeedForce:  envBool("MINI_VAULT_SEED_FORCE", false),
		TLS:        envBool("MINI_VAULT_TLS", false),
		TLSCert:    envStr("MINI_VAULT_TLS_CERT", ""),
		TLSKey:     envStr("MINI_VAULT_TLS_KEY", ""),
		LogLevel:   strings.ToLower(envStr("MINI_VAULT_LOG_LEVEL", "info")),
		LogFormat:  strings.ToLower(envStr("MINI_VAULT_LOG_FORMAT", "text")),
	}

	for _, t := range strings.Split(envStr("MINI_VAULT_TOKENS", ""), ",") {
		if t = strings.TrimSpace(t); t != "" {
			cfg.Tokens = append(cfg.Tokens, t)
		}
	}
	if len(cfg.Tokens) == 0 {
		return nil, errors.New("MINI_VAULT_TOKENS must be set to one or more comma-separated tokens")
	}

	if raw := os.Getenv("MINI_VAULT_MASTER_KEY"); raw != "" {
		mk, err := decodeKey(raw)
		if err != nil {
			return nil, fmt.Errorf("MINI_VAULT_MASTER_KEY: %w", err)
		}
		cfg.MasterKey = mk
	}

	if cfg.TLS && (cfg.TLSCert == "" || cfg.TLSKey == "") {
		return nil, errors.New("MINI_VAULT_TLS_CERT and MINI_VAULT_TLS_KEY must be set when MINI_VAULT_TLS=true")
	}

	return cfg, nil
}

// EncryptionEnabled reports whether at-rest encryption is configured.
func (c *Config) EncryptionEnabled() bool { return len(c.MasterKey) == 32 }

// decodeKey accepts a 32-byte key as 64 hex chars or base64 (std or raw, padded or not).
func decodeKey(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("must decode to 32 bytes (provide 64 hex chars or base64 of a 32-byte key)")
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}
