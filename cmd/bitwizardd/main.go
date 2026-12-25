// Command bitwizardd is the BitWizard server: one process, one SQLite file.
//
// It is meant to sit behind a VPN or a TLS-terminating reverse proxy. Started on a
// non-loopback address without TLS it refuses to run unless told the link is
// protected some other way.
//
// `bitwizardd disable-2fa` turns two-factor sign-in off for an owner who has lost the
// authenticator app or the passkeys, and the recovery codes too. It works because whoever can read the
// server's files is past everything that two-factor sign-in protects; the vault itself
// stays closed without the master password.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // notifications give the time where the owner is

	"github.com/Efrizal-m/bitwizard/internal/backup"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/notify"
	"github.com/Efrizal-m/bitwizard/internal/server"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/webui"
)

var version = "dev"

func main() {
	run := serve
	if len(os.Args) > 1 && os.Args[1] == "disable-2fa" {
		run = disableTwoFactor
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bitwizardd:", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

const (
	databaseName = "bitwizard.db"
	keyName      = "server.key"
)

func dataDirFlag() *string {
	return flag.String("data-dir", env("BITWIZARD_DATA_DIR", "data"), "directory for the database, the server key, backups and the setup token")
}

func disableTwoFactor() error {
	dataDir := dataDirFlag()
	flag.Parse()
	path := filepath.Join(*dataDir, databaseName)
	if _, err := os.Stat(path); err != nil {
		return err // rather than creating an empty database there
	}
	st, err := store.Open(path)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	user, err := st.FirstUser(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("this server has no account yet")
	}
	if err != nil {
		return err
	}
	passkeys, err := st.Passkeys(ctx, user.ID)
	if err != nil {
		return err
	}
	if user.TOTPSecret == nil && len(passkeys) == 0 {
		fmt.Printf("Two-factor sign-in is not on for %s.\n", user.Email)
		return nil
	}
	now := time.Now().UnixMilli()
	if err := st.DisableTwoFactor(ctx, user.ID, now); err != nil {
		return err
	}
	e := store.AuditEvent{UserID: user.ID, Type: "two_factor_disabled", At: now, IP: "server", UserAgent: "bitwizardd", Detail: "disable-2fa"}
	err = st.AddAudit(ctx, e)
	// The running server sends what this leaves in the database.
	key := filepath.Join(*dataDir, keyName)
	if _, statErr := os.Stat(key); statErr == nil {
		if ring, keyErr := keyring.Load(key); keyErr == nil {
			notify.New(ctx, notify.Config{Store: st, Ring: ring}).Tell(ctx, notify.Event{AuditEvent: e})
		}
	}
	fmt.Printf("Two-factor sign-in is now off for %s. The master password alone is enough to sign in, so turn it on again soon.\n", user.Email)
	return err
}

func serve() error {
	listen := flag.String("listen", env("BITWIZARD_LISTEN", "127.0.0.1:8222"), "address to listen on")
	dataDir := dataDirFlag()
	tlsCert := flag.String("tls-cert", os.Getenv("BITWIZARD_TLS_CERT"), "TLS certificate file (serve HTTPS directly)")
	tlsKey := flag.String("tls-key", os.Getenv("BITWIZARD_TLS_KEY"), "TLS private key file")
	trustProxy := flag.Bool("trust-proxy", os.Getenv("BITWIZARD_TRUST_PROXY") == "1", "take client address and scheme from X-Forwarded-* (only behind your own reverse proxy)")
	insecureHTTP := flag.Bool("insecure-http", os.Getenv("BITWIZARD_INSECURE_HTTP") == "1", "allow plain HTTP on a non-loopback address (only on a private network such as a VPN)")
	logJSON := flag.Bool("log-json", os.Getenv("BITWIZARD_LOG_JSON") == "1", "write logs as JSON")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}

	var handler slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *logJSON {
		handler = slog.NewJSONHandler(os.Stderr, nil)
	}
	log := slog.New(handler)

	useTLS := *tlsCert != "" || *tlsKey != ""
	if useTLS && (*tlsCert == "" || *tlsKey == "") {
		return errors.New("--tls-cert and --tls-key must be given together")
	}
	if !useTLS && !*insecureHTTP && !loopback(*listen) {
		return fmt.Errorf("refusing to serve plain HTTP on %s: listen on 127.0.0.1 behind a TLS reverse proxy, pass --tls-cert/--tls-key, or pass --insecure-http if this address is only reachable over a VPN", *listen)
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(*dataDir, databaseName))
	if err != nil {
		return err
	}
	defer st.Close()
	ring, err := keyring.Load(filepath.Join(*dataDir, keyName))
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	backups := backup.New(ctx, backup.Config{
		Store: st, Ring: ring, Dir: filepath.Join(*dataDir, "backups"), Logger: log, Version: version,
		GoogleURL: os.Getenv("BITWIZARD_TEST_GOOGLE_URL"),
	})
	notices := notify.New(ctx, notify.Config{
		Store: st, Ring: ring, Backups: backups.Status, Logger: log, TelegramURL: os.Getenv("BITWIZARD_TEST_TELEGRAM_URL"),
	})

	web, err := webui.New()
	if err != nil {
		return err
	}
	if !web.Complete() {
		log.Warn("this binary was built without the web vault; build with `make build` to include it")
	}

	tokenPath := filepath.Join(*dataDir, "setup-token")
	srv, err := server.New(ctx, server.Config{
		Store: st, Ring: ring, Backup: backups, Notify: notices, Logger: log, Version: version, TrustProxy: *trustProxy, Web: web,
		OnSetupDone: func() {
			os.Remove(tokenPath)
			log.Info("account created; setup is now closed")
		},
	})
	if err != nil {
		return err
	}
	// The setup token goes to a file readable only by this user, never to the log.
	token, err := srv.NewSetupToken(ctx)
	if err != nil {
		return err
	}
	if token != "" {
		if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
			return err
		}
		log.Info("no account yet: create it from your own computer, in the web vault or with `bwz setup`, using the token in this file", "setup_token_file", tokenPath)
	} else {
		os.Remove(tokenPath)
	}

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		ErrorLog:          slog.NewLogLogger(handler, slog.LevelWarn),
	}
	go srv.RunMaintenance(ctx, time.Hour)
	var loops sync.WaitGroup
	loops.Go(func() { backups.Loop(ctx) })
	loops.Go(func() { notices.Loop(ctx) })

	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", *listen, "tls", useTLS, "version", version)
		if useTLS {
			errc <- httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errc <- httpServer.ListenAndServe()
		}
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = httpServer.Shutdown(shutdownCtx)
	loops.Wait() // they stop with ctx; the database must not close under them
	return err
}

// loopback reports whether a listen address is reachable only from this machine.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
