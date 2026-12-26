package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/danyanadamu/identity-portal/internal/app"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: identity-portal <serve|invite|export-dovecot>")
		os.Exit(2)
	}
	cmd := os.Args[1]
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dsn := os.Getenv("PORTAL_DB_DSN")
	if dsn == "" {
		log.Error("PORTAL_DB_DSN is required")
		os.Exit(2)
	}

	store, err := app.OpenStore(ctx, dsn)
	if err != nil {
		log.Error("open store", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	switch cmd {
	case "serve":
		policyPath := envOr("PORTAL_NAMESPACE_FILE", "/etc/identity-portal/reserved-names.json")
		policy, err := app.LoadNamespacePolicy(policyPath)
		if err != nil {
			log.Error("load namespace policy", "err", err)
			os.Exit(1)
		}
		sealer, err := app.NewSealerFromHexKey(os.Getenv("PORTAL_ENCRYPTION_KEY"))
		if err != nil {
			log.Error("invalid PORTAL_ENCRYPTION_KEY", "err", err)
			os.Exit(1)
		}
		dir := app.NewLLDAPClient(
			envOr("PORTAL_LLDAP_URL", "http://127.0.0.1:8022"),
			envOr("PORTAL_LLDAP_LDAP_URL", "ldap://127.0.0.1:3890"),
			envOr("PORTAL_LLDAP_BASE_DN", "dc=nada,dc=mu"),
			envOr("PORTAL_LLDAP_USER", "admin"),
			os.Getenv("PORTAL_LLDAP_PASSWORD"),
		)
		cfg := app.Config{
			ListenAddr:     envOr("PORTAL_LISTEN_ADDR", "127.0.0.1:8021"),
			MetricsAddr:    envOr("PORTAL_METRICS_ADDR", "127.0.0.1:9311"),
			PublicURL:      envOr("PORTAL_PUBLIC_URL", "https://auth.nada.mu"),
			PortalURL:      envOr("PORTAL_BASE_URL", "https://auth.nada.mu"),
			MailDomain:     envOr("PORTAL_MAIL_DOMAIN", "nada.mu"),
			SMTPHost:       envOr("PORTAL_SMTP_HOST", "127.0.0.1"),
			SMTPPort:       envOr("PORTAL_SMTP_PORT", "587"),
			SMTPUser:       os.Getenv("PORTAL_SMTP_USER"),
			SMTPPass:       os.Getenv("PORTAL_SMTP_PASS"),
			SMTPFrom:       envOr("PORTAL_SMTP_FROM", "noreply@auth.nada.mu"),
			SMTPUseTLS:     envOr("PORTAL_SMTP_USE_TLS", "true") == "true",
			MailmapHookURL: os.Getenv("PORTAL_MAILMAP_HOOK_URL"),
			DovecotFile:    os.Getenv("PORTAL_DOVECOT_FILE"),
			TiersToken:     os.Getenv("PORTAL_TIERS_TOKEN"),
			TrustedProxy:   envOr("PORTAL_TRUSTED_PROXY", "true") == "true",
			SecureCookies:  envOr("PORTAL_SECURE_COOKIES", "true") == "true",
		}
		srv := app.NewServer(cfg, policy, store, dir, sealer, log)
		if cfg.DovecotFile != "" {
			if err := srv.ExportDovecotMailPasswords(ctx); err != nil {
				log.Error("initial dovecot export failed", "err", err)
				os.Exit(1)
			}
		}

		httpSrv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           srv.Routes(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		metricsSrv := &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           srv.MetricsHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Info("metrics listening", "addr", cfg.MetricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("metrics server failed", "err", err)
			}
		}()
		go func() {
			<-ctx.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shCtx)
			_ = metricsSrv.Shutdown(shCtx)
		}()
		log.Info("identity-portal listening", "addr", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("http server failed", "err", err)
			os.Exit(1)
		}

	case "invite":
		fs := flag.NewFlagSet("invite", flag.ExitOnError)
		tier := fs.String("tier", "community", "tier key (community|members)")
		ttl := fs.Duration("ttl", 7*24*time.Hour, "invite TTL")
		_ = fs.Parse(os.Args[2:])
		code, err := app.GenerateToken()
		if err != nil {
			log.Error("generate token", "err", err)
			os.Exit(1)
		}
		if err := store.CreateInvite(ctx, code, *tier, "cli", *ttl); err != nil {
			log.Error("create invite", "err", err)
			os.Exit(1)
		}
		fmt.Println(strings.ToLower(code))

	case "export-dovecot":
		dest := envOr("PORTAL_DOVECOT_FILE", "/var/lib/identity-portal/dovecot/app-passwords")
		rows, err := store.ExportServiceHashes(ctx, "mail")
		if err != nil {
			log.Error("export query", "err", err)
			os.Exit(1)
		}
		if err := app.WriteDovecotAppPasswordsFile(dest, rows); err != nil {
			log.Error("write dovecot file", "err", err)
			os.Exit(1)
		}
		log.Info("exported dovecot app passwords", "count", len(rows), "dest", dest)

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(2)
	}
}
