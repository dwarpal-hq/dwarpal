// Command dwarpal-server is the Dwarpal control plane: API, policy, CA and
// audit. This file is the only place concrete adapters are wired together.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/audit"
	"github.com/dwarpal-hq/dwarpal/internal/auth"
	"github.com/dwarpal-hq/dwarpal/internal/ca"
	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/grants"
	"github.com/dwarpal-hq/dwarpal/internal/httpapi"
	"github.com/dwarpal-hq/dwarpal/internal/ids"
	"github.com/dwarpal-hq/dwarpal/internal/inventory"
	"github.com/dwarpal-hq/dwarpal/internal/policy"
	"github.com/dwarpal-hq/dwarpal/internal/store/memory"
	"github.com/dwarpal-hq/dwarpal/internal/version"
)

type config struct {
	listen    string
	dataDir   string
	policy    string
	inventory string
	users     string
	tlsCert   string
	tlsKey    string
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], log); err != nil {
		log.Error("dwarpal-server stopped", "err", err)
		os.Exit(1)
	}
}

func run(args []string, log *slog.Logger) error {
	cfg, err := parseFlags(args)
	if err != nil {
		return err
	}
	handler, err := build(cfg, log)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		log.Info("dwarpal-server listening", "addr", cfg.listen, "version", version.Version, "tls", cfg.tlsCert != "")
		if cfg.tlsCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func parseFlags(args []string) (config, error) {
	fs := flag.NewFlagSet("dwarpal-server", flag.ContinueOnError)
	var c config
	fs.StringVar(&c.listen, "listen", envOr("DWARPAL_LISTEN", ":8080"), "address to listen on")
	fs.StringVar(&c.dataDir, "data-dir", envOr("DWARPAL_DATA_DIR", "./data"), "directory for the CA key")
	fs.StringVar(&c.policy, "policy", envOr("DWARPAL_POLICY", "./config/policy.yaml"), "policy rules file")
	fs.StringVar(&c.inventory, "inventory", envOr("DWARPAL_INVENTORY", "./config/inventory.yaml"), "resource inventory file")
	fs.StringVar(&c.users, "users", envOr("DWARPAL_USERS", "./config/users.yaml"), "static users and tokens file")
	fs.StringVar(&c.tlsCert, "tls-cert", os.Getenv("DWARPAL_TLS_CERT"), "TLS certificate file (optional)")
	fs.StringVar(&c.tlsKey, "tls-key", os.Getenv("DWARPAL_TLS_KEY"), "TLS key file (optional)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if *showVersion {
		fmt.Println(version.Version)
		os.Exit(0)
	}
	if (c.tlsCert == "") != (c.tlsKey == "") {
		return config{}, errors.New("set both -tls-cert and -tls-key, or neither")
	}
	return c, nil
}

// build wires concrete adapters into the services and the API.
func build(c config, log *slog.Logger) (http.Handler, error) {
	if err := os.MkdirAll(c.dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	rules, err := loadFile(c.policy, policy.LoadYAML)
	if err != nil {
		return nil, err
	}
	inv, err := loadFile(c.inventory, inventory.LoadYAML)
	if err != nil {
		return nil, err
	}
	users, err := loadFile(c.users, auth.LoadYAML)
	if err != nil {
		return nil, err
	}
	sshCA, err := ca.LoadOrCreateSSHUserCA(filepath.Join(c.dataDir, "ssh_user_ca"), time.Now)
	if err != nil {
		return nil, err
	}

	store := memory.New()
	auditChain := audit.NewChain(memory.NewAuditLog())
	grantSvc := grants.NewService(grants.Deps{
		Requests: store, Grants: store, Resources: inv, Policy: rules, Audit: auditChain,
		NewID: ids.New, Now: time.Now,
	})
	certSvc := certs.NewService(store, inv, sshCA, auditChain, time.Now)

	log.Warn("milestone 1 keeps requests, grants and audit events in memory; they are lost on restart")
	return httpapi.NewHandler(httpapi.Deps{
		Auth: users, Resources: inv, Requests: grantSvc, Decisions: grantSvc,
		Grants: grantSvc, Certs: certSvc, SSHCA: sshCA, Log: log,
	}), nil
}

func loadFile[T any](path string, load func(io.Reader) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	v, err := load(f)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
