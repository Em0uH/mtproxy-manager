package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	Version = "1.0.0"

	SecretTypeClassic = "classic"
	SecretTypeSecure  = "secure"
	SecretTypeFakeTLS = "faketls"

	UpstreamDirect = "direct"
	UpstreamSOCKS5 = "socks5"
	UpstreamHTTP   = "http"

	RelayModeAuto   = "auto"   // Middle-proxy when ad_tag is set, direct DC otherwise
	RelayModeMiddle = "middle" // Always prefer middle-proxy (falls back to direct DC on failure)
	RelayModeDirect = "direct" // Always connect directly to Telegram DCs

	StatusRunning       = "running"
	StatusStopped       = "stopped"
	StatusQuotaExceeded = "quota_exceeded"
	StatusExpired       = "expired"
	StatusError         = "error"
)

var hexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// UpstreamConfig controls outbound egress for a single proxy instance.
type UpstreamConfig struct {
	Type     string `json:"type"`               // "direct", "socks5", "http"
	Host     string `json:"host,omitempty"`     // e.g. "127.0.0.1"
	Port     int    `json:"port,omitempty"`     // e.g. 1080 or 8080
	Username string `json:"username,omitempty"` // optional
	Password string `json:"password,omitempty"` // optional
}

// Address returns host:port for non-direct upstream proxies.
func (u UpstreamConfig) Address() string {
	if u.Host == "" || u.Port <= 0 {
		return ""
	}
	if strings.Contains(u.Host, ":") && !strings.HasPrefix(u.Host, "[") {
		return fmt.Sprintf("[%s]:%d", u.Host, u.Port)
	}
	return fmt.Sprintf("%s:%d", u.Host, u.Port)
}

// DisplayLabel returns a compact human-readable description without secrets.
func (u UpstreamConfig) DisplayLabel() string {
	switch u.Type {
	case UpstreamSOCKS5:
		return "SOCKS5 " + u.Address()
	case UpstreamHTTP:
		return "HTTP " + u.Address()
	default:
		return "direct"
	}
}

// ProxyLimits stores optional traffic quota, speed cap, connection cap, and expiry.
type ProxyLimits struct {
	QuotaBytes         int64  `json:"quota_bytes"`          // 0 = unlimited (upload + download)
	UploadLimitKBps    int64  `json:"upload_limit_kbps"`    // 0 = unlimited (KB/s)
	DownloadLimitKBps  int64  `json:"download_limit_kbps"`  // 0 = unlimited (KB/s)
	MaxConnections     int    `json:"max_connections"`      // 0 = unlimited
	ExpiresAt          string `json:"expires_at,omitempty"` // RFC3339 or YYYY-MM-DD, empty = never
}

// Proxy represents one managed Telegram MTProto proxy instance.
type Proxy struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Enabled       bool           `json:"enabled"`
	ListenHost    string         `json:"listen_host"` // default "0.0.0.0"
	Port          int            `json:"port"`
	PublicHost    string         `json:"public_host,omitempty"` // overrides global server IP/domain in links
	SecretType    string         `json:"secret_type"`           // classic, secure, faketls
	SecretKey     string         `json:"secret_key"`            // bare 32 hex chars (16 bytes) for @MTProxybot
	TLSDomain     string         `json:"tls_domain,omitempty"`  // SNI domain for faketls, e.g. cloudflare.com
	ADTag         string         `json:"ad_tag,omitempty"`      // 32 hex chars from @MTProxybot
	RelayMode     string         `json:"relay_mode"`            // auto, middle, direct
	Upstream      UpstreamConfig `json:"upstream"`
	Limits        ProxyLimits    `json:"limits"`
	UploadBytes   int64          `json:"upload_bytes"`
	DownloadBytes int64          `json:"download_bytes"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	Note          string         `json:"note,omitempty"`
}

// FullSecret returns the client-facing MTProto secret string (with dd/ee + hex domain prefix if applicable).
func (p *Proxy) FullSecret() string {
	key := strings.ToLower(p.SecretKey)
	switch p.SecretType {
	case SecretTypeSecure:
		return "dd" + key
	case SecretTypeFakeTLS:
		domain := strings.ToLower(strings.TrimSpace(p.TLSDomain))
		if domain == "" {
			domain = "cloudflare.com"
		}
		return "ee" + key + hex.EncodeToString([]byte(domain))
	default:
		return key
	}
}

// EffectiveHost returns the host used in tg://proxy links.
func (p *Proxy) EffectiveHost(globalPublicHost string) string {
	if strings.TrimSpace(p.PublicHost) != "" {
		return strings.TrimSpace(p.PublicHost)
	}
	if strings.TrimSpace(globalPublicHost) != "" {
		return strings.TrimSpace(globalPublicHost)
	}
	if p.ListenHost != "" && p.ListenHost != "0.0.0.0" && p.ListenHost != "::" {
		return p.ListenHost
	}
	return "127.0.0.1"
}

// TGLink returns the tg://proxy deep link.
func (p *Proxy) TGLink(globalPublicHost string) string {
	host := p.EffectiveHost(globalPublicHost)
	return fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s",
		url.QueryEscape(host), p.Port, url.QueryEscape(p.FullSecret()))
}

// WebLink returns the https://t.me/proxy link.
func (p *Proxy) WebLink(globalPublicHost string) string {
	host := p.EffectiveHost(globalPublicHost)
	return fmt.Sprintf("https://t.me/proxy?server=%s&port=%d&secret=%s",
		url.QueryEscape(host), p.Port, url.QueryEscape(p.FullSecret()))
}

// EffectiveRelayMode resolves "auto" into either "middle" or "direct".
func (p *Proxy) EffectiveRelayMode() string {
	switch p.RelayMode {
	case RelayModeMiddle:
		return RelayModeMiddle
	case RelayModeDirect:
		return RelayModeDirect
	default:
		if p.ADTag != "" {
			return RelayModeMiddle
		}
		return RelayModeDirect
	}
}

// IsExpired reports whether the proxy's optional expiry date has passed.
func (p *Proxy) IsExpired(now time.Time) bool {
	exp := ParseExpiry(p.Limits.ExpiresAt)
	if exp.IsZero() {
		return false
	}
	return now.After(exp)
}

// TotalBytes returns combined upload + download usage.
func (p *Proxy) TotalBytes() int64 {
	return p.UploadBytes + p.DownloadBytes
}

// ParseExpiry parses either RFC3339 or YYYY-MM-DD (end of day UTC).
func ParseExpiry(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
	}
	return time.Time{}
}

// NormalizeAndValidate validates and fills safe defaults for a Proxy.
func (p *Proxy) NormalizeAndValidate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("proxy name is required")
	}
	if p.ListenHost == "" {
		p.ListenHost = "0.0.0.0"
	}
	if p.Port < 1 || p.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	p.PublicHost = strings.TrimSpace(p.PublicHost)

	if p.SecretType == "" {
		p.SecretType = SecretTypeFakeTLS
	}
	switch p.SecretType {
	case SecretTypeClassic, SecretTypeSecure, SecretTypeFakeTLS:
	default:
		return fmt.Errorf("invalid secret_type: %s", p.SecretType)
	}

	p.SecretKey = strings.ToLower(strings.TrimSpace(p.SecretKey))
	if p.SecretKey == "" {
		key, err := GenerateSecretKey()
		if err != nil {
			return err
		}
		p.SecretKey = key
	} else {
		// Allow user to paste a full dd/ee secret and extract the bare 16-byte key cleanly.
		if extracted, st, dom, ok := ParseSecretInput(p.SecretKey); ok {
			p.SecretKey = extracted
			if st == SecretTypeFakeTLS && p.TLSDomain == "" && dom != "" {
				p.TLSDomain = dom
			}
		}
		if len(p.SecretKey) != 32 || !hexRe.MatchString(p.SecretKey) {
			return errors.New("secret_key must be exactly 32 hexadecimal characters (16 bytes)")
		}
	}

	p.TLSDomain = strings.ToLower(strings.TrimSpace(p.TLSDomain))
	if p.SecretType == SecretTypeFakeTLS && p.TLSDomain == "" {
		p.TLSDomain = "cloudflare.com"
	}

	p.ADTag = strings.ToLower(strings.TrimSpace(p.ADTag))
	if p.ADTag != "" {
		if len(p.ADTag) != 32 || !hexRe.MatchString(p.ADTag) {
			return errors.New("ad_tag must be exactly 32 hexadecimal characters (obtained from @MTProxybot)")
		}
	}

	if p.RelayMode == "" {
		p.RelayMode = RelayModeAuto
	}
	switch p.RelayMode {
	case RelayModeAuto, RelayModeMiddle, RelayModeDirect:
	default:
		return fmt.Errorf("invalid relay_mode: %s", p.RelayMode)
	}

	if p.Upstream.Type == "" {
		p.Upstream.Type = UpstreamDirect
	}
	switch p.Upstream.Type {
	case UpstreamDirect:
		p.Upstream.Host = ""
		p.Upstream.Port = 0
		p.Upstream.Username = ""
		p.Upstream.Password = ""
	case UpstreamSOCKS5, UpstreamHTTP:
		p.Upstream.Host = strings.TrimSpace(p.Upstream.Host)
		if p.Upstream.Host == "" {
			return errors.New("upstream host is required for socks5/http mode")
		}
		if p.Upstream.Port < 1 || p.Upstream.Port > 65535 {
			return errors.New("upstream port must be between 1 and 65535")
		}
	default:
		return fmt.Errorf("invalid upstream type: %s", p.Upstream.Type)
	}

	if p.Limits.QuotaBytes < 0 {
		p.Limits.QuotaBytes = 0
	}
	if p.Limits.UploadLimitKBps < 0 {
		p.Limits.UploadLimitKBps = 0
	}
	if p.Limits.DownloadLimitKBps < 0 {
		p.Limits.DownloadLimitKBps = 0
	}
	if p.Limits.MaxConnections < 0 {
		p.Limits.MaxConnections = 0
	}
	if strings.TrimSpace(p.Limits.ExpiresAt) != "" && ParseExpiry(p.Limits.ExpiresAt).IsZero() {
		return errors.New("expires_at must be YYYY-MM-DD or RFC3339 format")
	}

	return nil
}

// GenerateSecretKey returns a cryptographically random 16-byte key encoded as 32 lowercase hex chars.
func GenerateSecretKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateID returns a random short hex ID for proxies.
func GenerateID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("p%d", time.Now().UnixNano())
	}
	return "px_" + hex.EncodeToString(b)
}

// ParseSecretInput extracts bare 32-hex key, secret type, and optional TLS domain from a pasted secret.
func ParseSecretInput(raw string) (key, secretType, domain string, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !hexRe.MatchString(s) {
		return "", "", "", false
	}
	switch {
	case len(s) == 32:
		return s, SecretTypeClassic, "", true
	case len(s) == 34 && strings.HasPrefix(s, "dd"):
		return s[2:], SecretTypeSecure, "", true
	case len(s) > 34 && strings.HasPrefix(s, "ee") && len(s)%2 == 0:
		domBytes, err := hex.DecodeString(s[34:])
		if err != nil {
			return "", "", "", false
		}
		return s[2:34], SecretTypeFakeTLS, string(domBytes), true
	default:
		return "", "", "", false
	}
}

// Settings holds global application settings persisted in the store.
type Settings struct {
	ServerPublicIP     string         `json:"server_public_ip"`      // Global IP/domain used in tg:// links
	NATPublicIP        string         `json:"nat_public_ip"`         // Optional explicit IPv4 used in MiddleProxy key derivation
	DefaultTLSDomain   string         `json:"default_tls_domain"`    // Default SNI domain for new Fake-TLS proxies
	Language           string         `json:"language"`              // "fa" or "en"
	Theme              string         `json:"theme"`                 // "dark" or "light"
	TGConfigUpstream   UpstreamConfig `json:"tg_config_upstream"`    // Optional proxy for fetching core.telegram.org files
	AutoRefreshConfig  bool           `json:"auto_refresh_config"`   // Refresh proxy-secret/proxy-multi.conf periodically
	ProxySecretURL     string         `json:"proxy_secret_url"`      // Default https://core.telegram.org/getProxySecret
	ProxyConfigURL     string         `json:"proxy_config_url"`      // Default https://core.telegram.org/getProxyConfig
	EnableMaskFronting bool           `json:"enable_mask_fronting"`  // Forward non-matching TLS probes to real SNI domain
}

// DefaultSettings returns sane defaults.
func DefaultSettings() Settings {
	return Settings{
		DefaultTLSDomain:   "cloudflare.com",
		Language:           "fa",
		Theme:              "dark",
		TGConfigUpstream:   UpstreamConfig{Type: UpstreamDirect},
		AutoRefreshConfig:  true,
		ProxySecretURL:     "https://core.telegram.org/getProxySecret",
		ProxyConfigURL:     "https://core.telegram.org/getProxyConfig",
		EnableMaskFronting: true,
	}
}

// AdminAccount stores panel credentials using salted PBKDF2-HMAC-SHA256.
type AdminAccount struct {
	Username     string `json:"username"`
	PasswordSalt string `json:"password_salt"`
	PasswordHash string `json:"password_hash"`
	Iterations   int    `json:"iterations"`
}

// Database is the full persisted state file.
type Database struct {
	Admin    AdminAccount `json:"admin"`
	Settings Settings     `json:"settings"`
	Proxies  []Proxy      `json:"proxies"`
}
