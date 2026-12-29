package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"mtproxy-manager/internal/config"
)

const pbkdf2Iterations = 100000

// Store manages thread-safe atomic persistence for proxies, settings, admin auth, and sessions.
type Store struct {
	mu       sync.RWMutex
	path     string
	data     config.Database
	sessions map[string]sessionEntry
}

type sessionEntry struct {
	username  string
	expiresAt time.Time
}

// Open loads or initializes the JSON database inside dataDir.
// Returns (store, generatedPassword, err). generatedPassword is non-empty only on first initialization.
func Open(dataDir, initUser, initPass string) (*Store, string, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, "", fmt.Errorf("create data dir: %w", err)
	}
	path := filepath.Join(dataDir, "state.json")
	s := &Store{
		path:     path,
		sessions: make(map[string]sessionEntry),
	}

	raw, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			// Attempt .bak fallback
			bak, berr := os.ReadFile(path + ".bak")
			if berr != nil || json.Unmarshal(bak, &s.data) != nil {
				return nil, "", fmt.Errorf("corrupt state.json: %w", err)
			}
		}
		if s.data.Settings.ProxySecretURL == "" {
			def := config.DefaultSettings()
			s.data.Settings.ProxySecretURL = def.ProxySecretURL
		}
		if s.data.Settings.ProxyConfigURL == "" {
			def := config.DefaultSettings()
			s.data.Settings.ProxyConfigURL = def.ProxyConfigURL
		}
		if s.data.Settings.DefaultTLSDomain == "" {
			s.data.Settings.DefaultTLSDomain = "cloudflare.com"
		}
		if s.data.Settings.Language == "" {
			s.data.Settings.Language = "fa"
		}
		if s.data.Settings.Theme == "" {
			s.data.Settings.Theme = "dark"
		}
		if s.data.Proxies == nil {
			s.data.Proxies = []config.Proxy{}
		}
		return s, "", nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read state.json: %w", err)
	}

	// First-time init
	if initUser == "" {
		initUser = "admin"
	}
	generated := ""
	pass := initPass
	if pass == "" {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return nil, "", err
		}
		pass = hex.EncodeToString(b)
		generated = pass
	}
	admin, err := hashAdmin(initUser, pass)
	if err != nil {
		return nil, "", err
	}
	s.data = config.Database{
		Admin:    admin,
		Settings: config.DefaultSettings(),
		Proxies:  []config.Proxy{},
	}
	if err := s.saveLocked(); err != nil {
		return nil, "", err
	}
	return s, generated, nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if _, err := os.Stat(s.path); err == nil {
		if old, rerr := os.ReadFile(s.path); rerr == nil {
			_ = os.WriteFile(s.path+".bak", old, 0600)
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) VerifyAdmin(username, password string) bool {
	s.mu.RLock()
	a := s.data.Admin
	s.mu.RUnlock()
	if subtle.ConstantTimeCompare([]byte(username), []byte(a.Username)) != 1 {
		return false
	}
	salt, err := hex.DecodeString(a.PasswordSalt)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(a.PasswordHash)
	if err != nil {
		return false
	}
	iters := a.Iterations
	if iters <= 0 {
		iters = pbkdf2Iterations
	}
	got := pbkdf2SHA256([]byte(password), salt, iters, len(expected))
	return subtle.ConstantTimeCompare(got, expected) == 1
}

func (s *Store) UpdateAdmin(username, password string) error {
	if username == "" || len(password) < 6 {
		return errors.New("username required and password must be at least 6 characters")
	}
	admin, err := hashAdmin(username, password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Admin = admin
	// Clear existing sessions on password change
	s.sessions = make(map[string]sessionEntry)
	return s.saveLocked()
}

func (s *Store) AdminUsername() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Admin.Username
}

func (s *Store) CreateSession(username string, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	s.mu.Lock()
	now := time.Now()
	for k, v := range s.sessions {
		if now.After(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessions[token] = sessionEntry{
		username:  username,
		expiresAt: now.Add(ttl),
	}
	s.mu.Unlock()
	return token, nil
}

func (s *Store) ValidateSession(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	s.mu.RLock()
	entry, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return "", false
	}
	return entry.username, true
}

func (s *Store) DeleteSession(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

func (s *Store) GetSettings() config.Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Settings
}

func (s *Store) UpdateSettings(st config.Settings) error {
	if st.DefaultTLSDomain == "" {
		st.DefaultTLSDomain = "cloudflare.com"
	}
	if st.Language != "fa" && st.Language != "en" {
		st.Language = "fa"
	}
	if st.Theme != "dark" && st.Theme != "light" {
		st.Theme = "dark"
	}
	if st.ProxySecretURL == "" {
		st.ProxySecretURL = "https://core.telegram.org/getProxySecret"
	}
	if st.ProxyConfigURL == "" {
		st.ProxyConfigURL = "https://core.telegram.org/getProxyConfig"
	}
	if st.TGConfigUpstream.Type == "" {
		st.TGConfigUpstream.Type = config.UpstreamDirect
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Settings = st
	return s.saveLocked()
}

func (s *Store) ListProxies() []config.Proxy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]config.Proxy, len(s.data.Proxies))
	copy(out, s.data.Proxies)
	return out
}

func (s *Store) GetProxy(id string) (config.Proxy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.data.Proxies {
		if p.ID == id {
			return p, true
		}
	}
	return config.Proxy{}, false
}

func (s *Store) AddProxy(p config.Proxy) (config.Proxy, error) {
	if err := p.NormalizeAndValidate(); err != nil {
		return config.Proxy{}, err
	}
	now := time.Now().UTC()
	p.ID = config.GenerateID()
	p.CreatedAt = now
	p.UpdatedAt = now

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.data.Proxies {
		if existing.Port == p.Port && existing.ListenHost == p.ListenHost {
			return config.Proxy{}, fmt.Errorf("port %d on %s is already used by proxy %q", p.Port, p.ListenHost, existing.Name)
		}
	}
	s.data.Proxies = append(s.data.Proxies, p)
	if err := s.saveLocked(); err != nil {
		s.data.Proxies = s.data.Proxies[:len(s.data.Proxies)-1]
		return config.Proxy{}, err
	}
	return p, nil
}

func (s *Store) UpdateProxy(id string, update func(*config.Proxy) error) (config.Proxy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.data.Proxies {
		if s.data.Proxies[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return config.Proxy{}, os.ErrNotExist
	}
	orig := s.data.Proxies[idx]
	next := orig
	if err := update(&next); err != nil {
		return config.Proxy{}, err
	}
	if err := next.NormalizeAndValidate(); err != nil {
		return config.Proxy{}, err
	}
	for i, existing := range s.data.Proxies {
		if i != idx && existing.Port == next.Port && existing.ListenHost == next.ListenHost {
			return config.Proxy{}, fmt.Errorf("port %d on %s is already used by proxy %q", next.Port, next.ListenHost, existing.Name)
		}
	}
	next.ID = orig.ID
	next.CreatedAt = orig.CreatedAt
	next.UpdatedAt = time.Now().UTC()
	s.data.Proxies[idx] = next
	if err := s.saveLocked(); err != nil {
		s.data.Proxies[idx] = orig
		return config.Proxy{}, err
	}
	return next, nil
}

func (s *Store) DeleteProxy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.data.Proxies {
		if s.data.Proxies[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return os.ErrNotExist
	}
	prev := make([]config.Proxy, len(s.data.Proxies))
	copy(prev, s.data.Proxies)
	s.data.Proxies = append(s.data.Proxies[:idx], s.data.Proxies[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		s.data.Proxies = prev
		return err
	}
	return nil
}

// SaveTrafficSnapshots updates upload/download counters in memory and persists to disk.
func (s *Store) SaveTrafficSnapshots(snapshots map[string][2]int64) error {
	if len(snapshots) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.data.Proxies {
		if snap, ok := snapshots[s.data.Proxies[i].ID]; ok {
			if s.data.Proxies[i].UploadBytes != snap[0] || s.data.Proxies[i].DownloadBytes != snap[1] {
				s.data.Proxies[i].UploadBytes = snap[0]
				s.data.Proxies[i].DownloadBytes = snap[1]
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

func hashAdmin(username, password string) (config.AdminAccount, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return config.AdminAccount{}, err
	}
	hash := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return config.AdminAccount{
		Username:     username,
		PasswordSalt: hex.EncodeToString(salt),
		PasswordHash: hex.EncodeToString(hash),
		Iterations:   pbkdf2Iterations,
	}, nil
}

// Pure stdlib PBKDF2-HMAC-SHA256 (RFC 2898) to avoid external dependencies.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	prf := hmac.New(sha256.New, password)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}
