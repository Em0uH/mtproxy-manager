package mtproto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/upstream"
)

// TGConfigStatus exposes MiddleProxy metadata state to the API/UI.
type TGConfigStatus struct {
	HasSecret        bool          `json:"has_secret"`
	SecretBytes      int           `json:"secret_bytes"`
	SecretSHA256     string        `json:"secret_sha256,omitempty"`
	KeySelectHex     string        `json:"key_select_hex,omitempty"`
	DCs              map[int]int   `json:"dcs"` // dc -> endpoint count
	DefaultDC        int           `json:"default_dc"`
	LastUpdated      string        `json:"last_updated,omitempty"`
	LastError        string        `json:"last_error,omitempty"`
}

// TGConfigManager caches and refreshes Telegram's proxy-secret and proxy-multi.conf files.
type TGConfigManager struct {
	mu           sync.RWMutex
	dir          string
	secret       []byte
	middleDCs    map[int][]string
	defaultDC    int
	lastUpdated  time.Time
	lastError    string
}

func NewTGConfigManager(dataDir string) *TGConfigManager {
	dir := filepath.Join(dataDir, "tgcache")
	_ = os.MkdirAll(dir, 0700)
	m := &TGConfigManager{
		dir:       dir,
		middleDCs: make(map[int][]string),
		defaultDC: 2,
	}
	m.loadFromDisk()
	return m
}

func (m *TGConfigManager) loadFromDisk() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sec, err := os.ReadFile(filepath.Join(m.dir, "proxy-secret")); err == nil && len(sec) >= 32 {
		m.secret = sec
	}
	if cfgRaw, err := os.ReadFile(filepath.Join(m.dir, "proxy-multi.conf")); err == nil {
		if dcs, def, err := ParseProxyConfig(string(cfgRaw)); err == nil && len(dcs) > 0 {
			m.middleDCs = dcs
			m.defaultDC = def
		}
	}
	if st, err := os.Stat(filepath.Join(m.dir, "proxy-multi.conf")); err == nil {
		m.lastUpdated = st.ModTime().UTC()
	}
}

// ParseProxyConfig parses Telegram's proxy-multi.conf text format.
func ParseProxyConfig(raw string) (map[int][]string, int, error) {
	dcs := make(map[int][]string)
	defaultDC := 2
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "default":
			if n, err := strconv.Atoi(strings.TrimSuffix(fields[1], ";")); err == nil && n > 0 {
				defaultDC = n
			}
		case "proxy_for":
			if len(fields) >= 3 {
				dc, err := strconv.Atoi(fields[1])
				if err != nil {
					continue
				}
				addr := strings.TrimSuffix(fields[2], ";")
				// Keep IPv4 endpoints first and clean format
				if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
					dcs[dc] = append(dcs[dc], addr)
				}
			}
		}
	}
	if len(dcs) == 0 {
		return nil, defaultDC, errors.New("no proxy_for IPv4 endpoints found in proxy-multi.conf")
	}
	return dcs, defaultDC, nil
}

// Refresh fetches fresh proxy-secret and proxy-multi.conf from Telegram (directly or via configured upstream).
func (m *TGConfigManager) Refresh(ctx context.Context, settings config.Settings) error {
	secretURL := settings.ProxySecretURL
	if secretURL == "" {
		secretURL = "https://core.telegram.org/getProxySecret"
	}
	configURL := settings.ProxyConfigURL
	if configURL == "" {
		configURL = "https://core.telegram.org/getProxyConfig"
	}
	client := upstream.NewHTTPClient(settings.TGConfigUpstream, 15*time.Second)

	secBytes, err := fetchURL(ctx, client, secretURL)
	if err != nil {
		m.setErr(fmt.Errorf("fetch proxy-secret: %w", err))
		return err
	}
	if len(secBytes) < 32 {
		err = fmt.Errorf("proxy-secret too short (%d bytes)", len(secBytes))
		m.setErr(err)
		return err
	}

	cfgBytes, err := fetchURL(ctx, client, configURL)
	if err != nil {
		m.setErr(fmt.Errorf("fetch proxy-multi.conf: %w", err))
		return err
	}
	dcs, defDC, err := ParseProxyConfig(string(cfgBytes))
	if err != nil {
		m.setErr(err)
		return err
	}

	_ = os.WriteFile(filepath.Join(m.dir, "proxy-secret"), secBytes, 0600)
	_ = os.WriteFile(filepath.Join(m.dir, "proxy-multi.conf"), cfgBytes, 0600)

	m.mu.Lock()
	m.secret = secBytes
	m.middleDCs = dcs
	m.defaultDC = defDC
	m.lastUpdated = time.Now().UTC()
	m.lastError = ""
	m.mu.Unlock()
	return nil
}

func (m *TGConfigManager) setErr(err error) {
	m.mu.Lock()
	m.lastError = err.Error()
	m.mu.Unlock()
}

func (m *TGConfigManager) Secret() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.secret) == 0 {
		return nil
	}
	cp := make([]byte, len(m.secret))
	copy(cp, m.secret)
	return cp
}

func (m *TGConfigManager) MiddleAddrs(dc int) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if addrs, ok := m.middleDCs[dc]; ok && len(addrs) > 0 {
		return append([]string(nil), addrs...)
	}
	abs := AbsDC(dc)
	if addrs, ok := m.middleDCs[abs]; ok && len(addrs) > 0 {
		return append([]string(nil), addrs...)
	}
	if mapped, ok := dcFallbackMap[abs]; ok {
		if addrs, ok := m.middleDCs[mapped]; ok && len(addrs) > 0 {
			return append([]string(nil), addrs...)
		}
	}
	if addrs, ok := m.middleDCs[m.defaultDC]; ok && len(addrs) > 0 {
		return append([]string(nil), addrs...)
	}
	if addrs, ok := FallbackMiddleDCIPv4[abs]; ok {
		return addrs
	}
	return FallbackMiddleDCIPv4[2]
}

func (m *TGConfigManager) Status() TGConfigStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := TGConfigStatus{
		HasSecret:   len(m.secret) >= 32,
		SecretBytes: len(m.secret),
		DCs:         make(map[int]int, len(m.middleDCs)),
		DefaultDC:   m.defaultDC,
		LastError:   m.lastError,
	}
	if len(m.secret) >= 4 {
		sum := sha256.Sum256(m.secret)
		st.SecretSHA256 = hex.EncodeToString(sum[:8])
		st.KeySelectHex = hex.EncodeToString(m.secret[:4])
	}
	for dc, list := range m.middleDCs {
		st.DCs[dc] = len(list)
	}
	if !m.lastUpdated.IsZero() {
		st.LastUpdated = m.lastUpdated.Format(time.RFC3339)
	}
	return st
}

func fetchURL(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mtproxy-mgr/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
}
