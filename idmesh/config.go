// Node configuration: TOML file plus IDMESH_* environment overrides.
package idmesh

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the runtime configuration of one authority. The TOML file uses flat
// keys; environment variables override file values, which override defaults.
type Config struct {
	NodeID                 string `toml:"node_id"`
	NodeName               string `toml:"node_name"`
	Listen                 string `toml:"listen"`
	WSListen               string `toml:"ws_listen"`
	AdvertiseURL           string `toml:"advertise_url"`
	DataDir                string `toml:"data_dir"`
	DBPath                 string `toml:"db_path"`
	KeyPath                string `toml:"key_path"`
	AdminToken             string `toml:"admin_token"`
	TLSCert                string `toml:"tls_cert"`
	TLSKey                 string `toml:"tls_key"`
	SessionTTLSeconds      int64  `toml:"session_ttl_seconds"`
	AccessTokenTTLSeconds  int64  `toml:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds int64  `toml:"refresh_token_ttl_seconds"`
	CodeTTLSeconds         int64  `toml:"code_ttl_seconds"`
	AuthRequestTTLSeconds  int64  `toml:"auth_request_ttl_seconds"`
	MagicLinkTTLSeconds    int64  `toml:"magic_link_ttl_seconds"`
	SecondFactor           string `toml:"second_factor"`
	LoginRateLimit         int    `toml:"login_rate_limit"`
	MagicRateLimit         int    `toml:"magic_rate_limit"`
	SMTPHost               string `toml:"smtp_host"`
	SMTPPort               int    `toml:"smtp_port"`
	SMTPFrom               string `toml:"smtp_from"`
	SMTPUsername           string `toml:"smtp_username"`
	SMTPPassword           string `toml:"smtp_password"`
	SMTPStartTLS           bool   `toml:"smtp_starttls"`
	SMTPSSL                bool   `toml:"smtp_ssl"`
	Notifiers              string `toml:"notifiers"`
	WebhookURL             string `toml:"webhook_url"`
	SMSEndpoint            string `toml:"sms_endpoint"`
	SMSFrom                string `toml:"sms_from"`
	SMSAPIKey              string `toml:"sms_api_key"`
	AuthPluginURL          string `toml:"auth_plugin_url"`
	AuthPluginSecret       string `toml:"auth_plugin_secret"`
	UserDataPluginURL      string `toml:"user_data_plugin_url"`
	UserDataPluginSecret   string `toml:"user_data_plugin_secret"`
	SyncIntervalSeconds    int64  `toml:"sync_interval_seconds"`
	Demo                   bool   `toml:"demo"`
}

// DefaultConfig returns the built-in configuration defaults.
func DefaultConfig() Config {
	return Config{
		NodeID:                 "idm:s1.corp",
		NodeName:               "idmesh authority",
		Listen:                 "127.0.0.1:8080",
		DataDir:                "./data",
		SessionTTLSeconds:      12 * 3600,
		AccessTokenTTLSeconds:  600,
		RefreshTokenTTLSeconds: 30 * 86400,
		CodeTTLSeconds:         60,
		AuthRequestTTLSeconds:  600,
		MagicLinkTTLSeconds:    600,
		SecondFactor:           "totp",
		LoginRateLimit:         10,
		MagicRateLimit:         5,
		SMTPPort:               587,
		Notifiers:              "console",
	}
}

// LoadConfig reads a TOML file (when it exists), applies environment overrides
// and derives default paths.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			data, err := os.ReadFile(path)
			if err != nil {
				return cfg, err
			}
			if _, err := toml.Decode(string(data), &cfg); err != nil {
				return cfg, fmt.Errorf("idmesh: invalid config %s: %w", path, err)
			}
		} else if !os.IsNotExist(err) {
			return cfg, err
		}
	}
	defaults := DefaultConfig()

	setStr := func(v *string, env string) {
		if s := os.Getenv(env); s != "" {
			*v = s
		}
	}
	setStr(&cfg.NodeID, "IDMESH_NODE_ID")
	setStr(&cfg.NodeName, "IDMESH_NODE_NAME")
	setStr(&cfg.Listen, "IDMESH_LISTEN")
	setStr(&cfg.WSListen, "IDMESH_WS_LISTEN")
	setStr(&cfg.AdvertiseURL, "IDMESH_ADVERTISE_URL")
	setStr(&cfg.DataDir, "IDMESH_DATA_DIR")
	setStr(&cfg.DBPath, "IDMESH_DB_PATH")
	setStr(&cfg.KeyPath, "IDMESH_KEY_PATH")
	setStr(&cfg.AdminToken, "IDMESH_ADMIN_TOKEN")
	setStr(&cfg.TLSCert, "IDMESH_TLS_CERT")
	setStr(&cfg.TLSKey, "IDMESH_TLS_KEY")
	setStr(&cfg.SMTPHost, "IDMESH_SMTP_HOST")
	setStr(&cfg.SMTPFrom, "IDMESH_SMTP_FROM")
	setStr(&cfg.SMTPUsername, "IDMESH_SMTP_USERNAME")
	setStr(&cfg.SMTPPassword, "IDMESH_SMTP_PASSWORD")
	setStr(&cfg.Notifiers, "IDMESH_NOTIFIERS")
	setStr(&cfg.WebhookURL, "IDMESH_WEBHOOK_URL")
	setStr(&cfg.SMSEndpoint, "IDMESH_SMS_ENDPOINT")
	setStr(&cfg.SMSFrom, "IDMESH_SMS_FROM")
	setStr(&cfg.SMSAPIKey, "IDMESH_SMS_API_KEY")
	setStr(&cfg.AuthPluginURL, "IDMESH_AUTH_PLUGIN_URL")
	setStr(&cfg.AuthPluginSecret, "IDMESH_AUTH_PLUGIN_SECRET")
	setStr(&cfg.UserDataPluginURL, "IDMESH_USER_DATA_PLUGIN_URL")
	setStr(&cfg.UserDataPluginSecret, "IDMESH_USER_DATA_PLUGIN_SECRET")

	if v := os.Getenv("IDMESH_SYNC_INTERVAL_SECONDS"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cfg.SyncIntervalSeconds = n
		}
	}
	if cfg.SessionTTLSeconds == 0 {
		cfg.SessionTTLSeconds = defaults.SessionTTLSeconds
	}
	if cfg.AccessTokenTTLSeconds == 0 {
		cfg.AccessTokenTTLSeconds = defaults.AccessTokenTTLSeconds
	}
	if cfg.RefreshTokenTTLSeconds == 0 {
		cfg.RefreshTokenTTLSeconds = defaults.RefreshTokenTTLSeconds
	}
	if cfg.CodeTTLSeconds == 0 {
		cfg.CodeTTLSeconds = defaults.CodeTTLSeconds
	}
	if cfg.AuthRequestTTLSeconds == 0 {
		cfg.AuthRequestTTLSeconds = defaults.AuthRequestTTLSeconds
	}
	if cfg.MagicLinkTTLSeconds == 0 {
		cfg.MagicLinkTTLSeconds = defaults.MagicLinkTTLSeconds
	}
	if v := os.Getenv("IDMESH_DEMO"); v == "1" || strings.EqualFold(v, "true") {
		cfg.Demo = true
	}
	if cfg.DBPath == "" {
		cfg.DBPath = filepathJoin(cfg.DataDir, "idmesh.db")
	}
	if cfg.KeyPath == "" {
		cfg.KeyPath = filepathJoin(cfg.DataDir, "node.key")
	}
	return cfg, nil
}

// ListenAddr is a parsed host:port.
type ListenAddr struct {
	Host string
	Port int
}

// ParseListen splits `host:port`.
func ParseListen(value string) (ListenAddr, error) {
	idx := strings.LastIndex(value, ":")
	if idx <= 0 {
		return ListenAddr{}, fmt.Errorf("idmesh: listen must be host:port, got %q", value)
	}
	port, err := strconv.Atoi(value[idx+1:])
	if err != nil || port <= 0 || port > 65535 {
		return ListenAddr{}, fmt.Errorf("idmesh: invalid port in %q", value)
	}
	return ListenAddr{Host: value[:idx], Port: port}, nil
}

// FlagValue returns the argument after a flag, if present.
func FlagValue(args []string, name string) (string, bool) {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}
