// Command mini-vault is a minimal, Vault-KV-v2-compatible secret shim for the
// Drift data-migration service. It is NOT a Vault replacement; use HashiCorp
// Vault or OpenBao for production secrets.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ciphervault/mini-vault/internal/config"
	"github.com/ciphervault/mini-vault/internal/logging"
	"github.com/ciphervault/mini-vault/internal/server"
	"github.com/ciphervault/mini-vault/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "mini-vault: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return err
	}
	logger.Info("starting mini-vault",
		"addr", cfg.ListenAddr,
		"store", cfg.StorePath,
		"tls", cfg.TLS,
		"at_rest_encryption", cfg.EncryptionEnabled(),
		"tokens", len(cfg.Tokens),
	)

	st, err := store.New(cfg.StorePath, cfg.MasterKey)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}

	if err := applySeed(st, cfg, logger); err != nil {
		return fmt.Errorf("seed: %w", err)
	}

	srv := server.New(st, cfg.Tokens, logger)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.ListenAddr)
		if cfg.TLS {
			errCh <- httpSrv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case <-stop:
		logger.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	logger.Info("stopped")
	return nil
}

// applySeed loads the optional seed file and merges new entries into the store.
// On the default path (SeedForce=false) the seed only applies on first run,
// i.e. when the store file did not yet exist before this process opened it.
func applySeed(st *store.Store, cfg *config.Config, logger *slog.Logger) error {
	if cfg.SeedPath == "" {
		return nil
	}
	if !cfg.SeedForce {
		if _, err := os.Stat(cfg.StorePath); err == nil {
			logger.Info("seed skipped (store exists; set MINI_VAULT_SEED_FORCE=true to apply)", "seed", cfg.SeedPath)
			return nil
		}
	}
	raw, err := os.ReadFile(cfg.SeedPath)
	if err != nil {
		return fmt.Errorf("read seed: %w", err)
	}
	var seed map[string]map[string]string
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("parse seed: %w", err)
	}
	added, err := st.MergeSeed(seed)
	if err != nil {
		return err
	}
	logger.Info("seed applied", "added", added, "total", len(st.Paths()))
	return nil
}
