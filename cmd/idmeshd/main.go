package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/idmesh-labs/authority-go/idmesh"
)

const version = "0.1.0"

func main() {
	args := os.Args[1:]
	for _, a := range args {
		if a == "--version" || a == "-v" {
			fmt.Println("idmeshd " + version)
			return
		}
	}
	configPath := "config/example.toml"
	if v, ok := idmesh.FlagValue(args, "--config"); ok {
		configPath = v
	}
	cfg, err := idmesh.LoadConfig(configPath)
	if err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	for _, a := range args {
		if a == "--demo" {
			cfg.Demo = true
		}
	}
	if cfg.AdminToken == "" {
		log.Fatal("idmeshd: admin_token is required (config key admin_token or IDMESH_ADMIN_TOKEN)")
	}
	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	store, err := idmesh.OpenStore(cfg.DBPath)
	if err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	defer store.Close()
	key, err := idmesh.LoadOrCreateKey(cfg.KeyPath)
	if err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	svc := idmesh.NewService(store, key, cfg)
	encKeyPath := filepath.Join(cfg.DataDir, "node.enc.key")
	enc, err := idmesh.LoadOrCreateEncryptionKey(encKeyPath)
	if err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	svc.EncryptionKey = enc
	svc.Notifiers = buildNotifiers(cfg)

	if cfg.WSListen != "" {
		wsAddr, err := idmesh.ParseListen(cfg.WSListen)
		if err != nil {
			log.Fatalf("idmeshd: %v", err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/federation/v1/stream", func(w http.ResponseWriter, r *http.Request) {
			idmesh.ServeWSStream(svc, w, r)
		})
		wsServer := &http.Server{
			Addr:    fmt.Sprintf("%s:%d", wsAddr.Host, wsAddr.Port),
			Handler: mux,
		}
		go func() {
			log.Printf("idmeshd: websocket stream on ws://%s:%d/federation/v1/stream", wsAddr.Host, wsAddr.Port)
			if err := wsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("idmeshd: websocket server: %v", err)
			}
		}()
	}
	if cfg.AuthPluginURL != "" {
		err := svc.Plugins.RegisterAuthMethod(idmesh.HttpAuthMethod{
			URL: cfg.AuthPluginURL, SharedSecret: cfg.AuthPluginSecret,
		})
		if err != nil {
			log.Printf("idmeshd: %v", err)
		}
	}
	if cfg.UserDataPluginURL != "" {
		svc.UserDataPlugin = idmesh.HTTPUserDataPlugin{
			URL: cfg.UserDataPluginURL, SharedSecret: cfg.UserDataPluginSecret,
		}
		log.Printf("idmeshd: user data plugin enabled at %s", cfg.UserDataPluginURL)
	}
	if cfg.SyncIntervalSeconds > 0 {
		idmesh.StartSyncWorker(cfg.DBPath, enc, cfg.NodeID, cfg.SyncIntervalSeconds)
		log.Printf("idmeshd: sync worker every %ds", cfg.SyncIntervalSeconds)
	}

	app := idmesh.NewApp(svc)
	addr, err := idmesh.ParseListen(cfg.Listen)
	if err != nil {
		log.Fatalf("idmeshd: %v", err)
	}
	useTLS := cfg.TLSCert != "" && cfg.TLSKey != ""
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	log.Printf("idmeshd %s: %s listening on %s://%s:%d", version, cfg.NodeID, scheme, addr.Host, addr.Port)
	server := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", addr.Host, addr.Port),
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if useTLS {
		err = server.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		err = server.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatalf("idmeshd: %v", err)
	}
}

func buildNotifiers(cfg idmesh.Config) []idmesh.Notifier {
	var out []idmesh.Notifier
	for _, name := range strings.Split(cfg.Notifiers, ",") {
		switch strings.TrimSpace(name) {
		case "console":
			out = append(out, idmesh.ConsoleNotifier{})
		case "smtp":
			if cfg.SMTPHost != "" {
				out = append(out, idmesh.SmtpNotifier{
					Host: cfg.SMTPHost, Port: cfg.SMTPPort, From: cfg.SMTPFrom,
					Username: cfg.SMTPUsername, Password: cfg.SMTPPassword,
					StartTLS: cfg.SMTPStartTLS, SSL: cfg.SMTPSSL,
				})
			}
		case "webhook":
			if cfg.WebhookURL != "" {
				out = append(out, idmesh.WebhookNotifier{URL: cfg.WebhookURL})
			}
		case "sms":
			if cfg.SMSEndpoint != "" {
				out = append(out, idmesh.SmsNotifier{
					Endpoint: cfg.SMSEndpoint, From: cfg.SMSFrom, APIKey: cfg.SMSAPIKey,
				})
			}
		}
	}
	return out
}
