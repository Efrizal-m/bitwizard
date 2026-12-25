// Command bitwizardd is the BitWizard server: one process, one SQLite file.
//
// It is meant to sit behind a VPN or a TLS-terminating reverse proxy. Started on a
// non-loopback address without TLS it refuses to run unless told the link is
// protected some other way.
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
	"syscall"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/server"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/webui"
)

var version = "dev"

func main() {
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

func run() error {
	listen := flag.String("listen", env("BITWIZARD_LISTEN", "127.0.0.1:8222"), "address to listen on")
	dataDir := flag.String("data-dir", env("BITWIZARD_DATA_DIR", "data"), "directory for the database and the setup token")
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
	st, err := store.Open(filepath.Join(*dataDir, "bitwizard.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	web, err := webui.New()
	if err != nil {
		return err
	}
	if !web.Complete() {
		log.Warn("this binary was built without the web vault; build with `make build` to include it")
	}

	tokenPath := filepath.Join(*dataDir, "setup-token")
	srv, err := server.New(ctx, server.Config{
		Store: st, Logger: log, Version: version, TrustProxy: *trustProxy, Web: web,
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
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return err
	}
	return nil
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
