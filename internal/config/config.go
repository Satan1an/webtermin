package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	DataDir  string         `yaml:"data_dir"`
	Security SecurityConfig `yaml:"security"`
	Terminal TerminalConfig `yaml:"terminal"`
	Logging  LoggingConfig  `yaml:"logging"`
	OIDC     OIDCConfig     `yaml:"oidc"`
	Notify   NotifyConfig   `yaml:"notify"`
	VulnScan VulnScanConfig `yaml:"vulnscan"`
}

// VulnScanConfig tunes the Security page's CVE scanner (see internal/vulnscan).
type VulnScanConfig struct {
	// IntervalHours is how often a scheduled scan re-downloads the
	// vulnerability database (~90 MB, ~2 GB on disk). 0 = weekly; a negative
	// value turns scheduled scans off, leaving only "Scan now".
	IntervalHours int `yaml:"interval_hours"`
}

// NotifyConfig sends alerts to a Telegram chat. Create a bot with @BotFather,
// put its token here, and the numeric chat id of the chat (or group) that
// should receive alerts. Empty token or chat id = notifications off.
type NotifyConfig struct {
	Telegram struct {
		BotToken string `yaml:"bot_token"`
		ChatID   string `yaml:"chat_id"`
	} `yaml:"telegram"`
	// Events limits alerts to these kinds; empty = all of them. See
	// internal/notify for the names (login, lockout, denied, reboot, setup,
	// service_failed, disk, updates, cve).
	Events []string `yaml:"events"`
	// DiskPct is the filesystem usage that triggers a disk alert (default 90).
	DiskPct int `yaml:"disk_pct"`
}

// OIDCConfig wires the panel to an external identity provider. When
// Issuer + ClientID + ClientSecret are all set, the login page surfaces a
// "Sign in with SSO" button and the OIDC code flow becomes available. Local
// password login keeps working in parallel — disable it by deleting the
// local admin account if you don't want it as a fallback.
type OIDCConfig struct {
	Issuer       string `yaml:"issuer"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	RedirectURL  string `yaml:"redirect_url"`
	DefaultRole  string `yaml:"default_role"`
}

func (o OIDCConfig) Enabled() bool {
	return o.Issuer != "" && o.ClientID != "" && o.ClientSecret != ""
}

type ServerConfig struct {
	Listen       string `yaml:"listen"`
	TLSCert      string `yaml:"tls_cert"`
	TLSKey       string `yaml:"tls_key"`
	ExternalHost string `yaml:"external_host"`
}

type SecurityConfig struct {
	SessionTTLMin     int  `yaml:"session_ttl_min"`
	PTYIdleTimeoutMin int  `yaml:"pty_idle_timeout_min"`
	Require2FA        bool `yaml:"require_2fa"`
	MaxLoginAttempts  int  `yaml:"max_login_attempts"`
	LockoutMin        int  `yaml:"lockout_min"`
}

type TerminalConfig struct {
	DefaultShell string `yaml:"default_shell"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
}

func (s SecurityConfig) SessionTTL() time.Duration {
	return time.Duration(s.SessionTTLMin) * time.Minute
}

func (s SecurityConfig) PTYIdleTimeout() time.Duration {
	return time.Duration(s.PTYIdleTimeoutMin) * time.Minute
}

func (s SecurityConfig) Lockout() time.Duration {
	return time.Duration(s.LockoutMin) * time.Minute
}

func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Listen: "0.0.0.0:8443",
		},
		DataDir: "./data",
		Security: SecurityConfig{
			SessionTTLMin:     240,
			PTYIdleTimeoutMin: 30,
			Require2FA:        false,
			MaxLoginAttempts:  5,
			LockoutMin:        15,
		},
		Logging: LoggingConfig{Level: "info"},
	}
}

func Load(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	abs, err := filepath.Abs(cfg.DataDir)
	if err == nil {
		cfg.DataDir = abs
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data_dir: %w", err)
	}
	return cfg, nil
}
