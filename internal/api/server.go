package api

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/logger"
	"mtproxy-manager/internal/mtproto"
	"mtproxy-manager/internal/store"
	"mtproxy-manager/internal/sysinfo"
	"mtproxy-manager/internal/upstream"
)

//go:embed web/*
var webFS embed.FS

const sessionCookieName = "mtproxy_session"

type Server struct {
	store    *store.Store
	engine   *mtproto.Engine
	tgConfig *mtproto.TGConfigManager
	log      *logger.RingLogger
	mux      *http.ServeMux

	loginMu    sync.Mutex
	loginFails map[string]loginAttempt
}

type loginAttempt struct {
	count   int
	resetAt time.Time
}

type ProxyDTO struct {
	config.Proxy
	Runtime mtproto.ProxyStatus `json:"runtime"`
}

func NewServer(st *store.Store, eng *mtproto.Engine, tgCfg *mtproto.TGConfigManager, lg *logger.RingLogger) *Server {
	s := &Server{
		store:      st,
		engine:     eng,
		tgConfig:   tgCfg,
		log:        lg,
		mux:        http.NewServeMux(),
		loginFails: make(map[string]loginAttempt),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// Public auth routes
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/me", s.handleMe)

	// Protected API routes
	s.mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.handleDashboard))
	s.mux.HandleFunc("GET /api/proxies", s.requireAuth(s.handleListProxies))
	s.mux.HandleFunc("POST /api/proxies", s.requireAuth(s.handleCreateProxy))
	s.mux.HandleFunc("GET /api/proxies/{id}", s.requireAuth(s.handleGetProxy))
	s.mux.HandleFunc("PUT /api/proxies/{id}", s.requireAuth(s.handleUpdateProxy))
	s.mux.HandleFunc("DELETE /api/proxies/{id}", s.requireAuth(s.handleDeleteProxy))
	s.mux.HandleFunc("POST /api/proxies/{id}/toggle", s.requireAuth(s.handleToggleProxy))
	s.mux.HandleFunc("POST /api/proxies/{id}/reset-traffic", s.requireAuth(s.handleResetTraffic))
	s.mux.HandleFunc("POST /api/proxies/{id}/rotate-secret", s.requireAuth(s.handleRotateSecret))

	s.mux.HandleFunc("POST /api/generate-secret", s.requireAuth(s.handleGenerateSecret))
	s.mux.HandleFunc("POST /api/upstream/test", s.requireAuth(s.handleTestUpstream))

	s.mux.HandleFunc("GET /api/tgconfig", s.requireAuth(s.handleGetTGConfig))
	s.mux.HandleFunc("POST /api/tgconfig/refresh", s.requireAuth(s.handleRefreshTGConfig))

	s.mux.HandleFunc("GET /api/settings", s.requireAuth(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/settings", s.requireAuth(s.handleUpdateSettings))
	s.mux.HandleFunc("POST /api/settings/password", s.requireAuth(s.handleChangePassword))

	s.mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleGetLogs))
	s.mux.HandleFunc("DELETE /api/logs", s.requireAuth(s.handleClearLogs))

	// Embedded Web UI
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	s.mux.Handle("/", fileServer)
}

func (s *Server) extractToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func (s *Server) requireAuth(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := s.extractToken(r)
		if _, ok := s.store.ValidateSession(tok); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		fn(w, r)
	}
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) checkRateLimit(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	att, ok := s.loginFails[ip]
	if ok && now.After(att.resetAt) {
		delete(s.loginFails, ip)
		return true
	}
	if ok && att.count >= 8 {
		return false
	}
	return true
}

func (s *Server) recordLoginFail(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	att := s.loginFails[ip]
	if now.After(att.resetAt) {
		att = loginAttempt{count: 0, resetAt: now.Add(5 * time.Minute)}
	}
	att.count++
	s.loginFails[ip] = att
}

func (s *Server) clearLoginFails(ip string) {
	s.loginMu.Lock()
	delete(s.loginFails, ip)
	s.loginMu.Unlock()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.checkRateLimit(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts; wait 5 minutes"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.store.VerifyAdmin(strings.TrimSpace(req.Username), req.Password) {
		s.recordLoginFail(ip)
		s.log.Warn("auth", "failed login attempt for user %q from %s", req.Username, ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	s.clearLoginFails(ip)
	tok, err := s.store.CreateSession(strings.TrimSpace(req.Username), 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create session"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	s.log.Info("auth", "admin %q logged in from %s", req.Username, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": strings.TrimSpace(req.Username),
		"token":    tok,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	tok := s.extractToken(r)
	if tok != "" {
		s.store.DeleteSession(tok)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetSettings()
	tok := s.extractToken(r)
	user, ok := s.store.ValidateSession(tok)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"language":      st.Language,
			"theme":         st.Theme,
			"version":       config.Version,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      user,
		"language":      st.Language,
		"theme":         st.Theme,
		"version":       config.Version,
	})
}

func (s *Server) buildProxyDTOs() []ProxyDTO {
	proxies := s.store.ListProxies()
	statuses := s.engine.GetStatuses()
	out := make([]ProxyDTO, 0, len(proxies))
	for _, p := range proxies {
		rt := statuses[p.ID]
		if rt.ID == "" {
			st := s.store.GetSettings()
			rt = mtproto.ProxyStatus{
				ID:            p.ID,
				Status:        config.StatusStopped,
				UploadBytes:   p.UploadBytes,
				DownloadBytes: p.DownloadBytes,
				FullSecret:    p.FullSecret(),
				TGLink:        p.TGLink(st.ServerPublicIP),
				WebLink:       p.WebLink(st.ServerPublicIP),
				EffectiveMode: p.EffectiveRelayMode(),
			}
		} else {
			p.UploadBytes = rt.UploadBytes
			p.DownloadBytes = rt.DownloadBytes
		}
		out = append(out, ProxyDTO{Proxy: p, Runtime: rt})
	}
	return out
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	dtos := s.buildProxyDTOs()
	var totalUp, totalDown, activeConns, totalConns int64
	var upBps, downBps float64
	running := 0
	withSponsor := 0
	withUpstream := 0
	for _, d := range dtos {
		totalUp += d.Runtime.UploadBytes
		totalDown += d.Runtime.DownloadBytes
		activeConns += d.Runtime.ActiveConns
		totalConns += d.Runtime.TotalConns
		upBps += d.Runtime.UpBps
		downBps += d.Runtime.DownBps
		if d.Runtime.Status == config.StatusRunning {
			running++
		}
		if d.ADTag != "" {
			withSponsor++
		}
		if d.Upstream.Type != config.UpstreamDirect {
			withUpstream++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": config.Version,
		"summary": map[string]any{
			"total_proxies":  len(dtos),
			"running_proxies": running,
			"with_sponsor":   withSponsor,
			"with_upstream":  withUpstream,
			"active_conns":   activeConns,
			"total_conns":    totalConns,
			"upload_bytes":   totalUp,
			"download_bytes": totalDown,
			"up_bps":         upBps,
			"down_bps":       downBps,
		},
		"proxies":  dtos,
		"sysinfo":  sysinfo.Collect(),
		"tgconfig": s.tgConfig.Status(),
		"settings": s.store.GetSettings(),
	})
}

func (s *Server) handleListProxies(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"proxies": s.buildProxyDTOs()})
}

func (s *Server) handleGetProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, d := range s.buildProxyDTOs() {
		if d.ID == id {
			writeJSON(w, http.StatusOK, d)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "proxy not found"})
}

func (s *Server) handleCreateProxy(w http.ResponseWriter, r *http.Request) {
	var p config.Proxy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid JSON: %v", err)})
		return
	}
	p.UploadBytes = 0
	p.DownloadBytes = 0
	// Default new proxies to enabled if omitted
	created, err := s.store.AddProxy(p)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	applyErr := s.engine.ApplyProxy(created)
	if applyErr != nil {
		s.log.Error("proxy", "created %q but failed to bind listener: %v", created.Name, applyErr)
	}
	dtos := s.buildProxyDTOs()
	for _, d := range dtos {
		if d.ID == created.ID {
			if applyErr != nil {
				writeJSON(w, http.StatusCreated, map[string]any{"proxy": d, "warning": applyErr.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"proxy": d})
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"proxy": created})
}

func (s *Server) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req config.Proxy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid JSON: %v", err)})
		return
	}

	updated, err := s.store.UpdateProxy(id, func(px *config.Proxy) error {
		px.Name = req.Name
		px.Enabled = req.Enabled
		px.ListenHost = req.ListenHost
		px.Port = req.Port
		px.PublicHost = req.PublicHost
		px.SecretType = req.SecretType
		if strings.TrimSpace(req.SecretKey) != "" {
			px.SecretKey = req.SecretKey
		}
		px.TLSDomain = req.TLSDomain
		px.ADTag = req.ADTag
		px.RelayMode = req.RelayMode
		px.Upstream = req.Upstream
		px.Limits = req.Limits
		px.Note = req.Note
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "proxy not found"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	applyErr := s.engine.ApplyProxy(updated)
	for _, d := range s.buildProxyDTOs() {
		if d.ID == updated.ID {
			if applyErr != nil {
				writeJSON(w, http.StatusOK, map[string]any{"proxy": d, "warning": applyErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"proxy": d})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxy": updated})
}

func (s *Server) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteProxy(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "proxy not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RemoveProxy(id)
	s.log.Info("proxy", "deleted proxy %s", id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleToggleProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, err := s.store.UpdateProxy(id, func(px *config.Proxy) error {
		px.Enabled = !px.Enabled
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	applyErr := s.engine.ApplyProxy(updated)
	for _, d := range s.buildProxyDTOs() {
		if d.ID == id {
			if applyErr != nil {
				writeJSON(w, http.StatusOK, map[string]any{"proxy": d, "warning": applyErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"proxy": d})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxy": updated})
}

func (s *Server) handleResetTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.engine.ResetTraffic(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.log.Info("proxy", "reset traffic for proxy %s", id)
	for _, d := range s.buildProxyDTOs() {
		if d.ID == id {
			writeJSON(w, http.StatusOK, map[string]any{"proxy": d})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRotateSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	newKey, err := config.GenerateSecretKey()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.store.UpdateProxy(id, func(px *config.Proxy) error {
		px.SecretKey = newKey
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	_ = s.engine.ApplyProxy(updated)
	s.log.Info("proxy", "rotated secret for proxy %q", updated.Name)
	for _, d := range s.buildProxyDTOs() {
		if d.ID == id {
			writeJSON(w, http.StatusOK, map[string]any{"proxy": d})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxy": updated})
}

func (s *Server) handleGenerateSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SecretType string `json:"secret_type"`
		TLSDomain  string `json:"tls_domain"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	key, err := config.GenerateSecretKey()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tmp := config.Proxy{
		SecretType: req.SecretType,
		SecretKey:  key,
		TLSDomain:  req.TLSDomain,
	}
	if tmp.SecretType == "" {
		tmp.SecretType = config.SecretTypeFakeTLS
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret_key":  key,
		"full_secret": tmp.FullSecret(),
	})
}

func (s *Server) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Upstream config.UpstreamConfig `json:"upstream"`
		Target   string                `json:"target"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res := upstream.Probe(ctx, req.Upstream, req.Target)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetTGConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.tgConfig.Status())
}

func (s *Server) handleRefreshTGConfig(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetSettings()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := s.tgConfig.Refresh(ctx, st); err != nil {
		s.log.Warn("tgconfig", "manual refresh failed: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":       false,
			"error":    err.Error(),
			"tgconfig": s.tgConfig.Status(),
		})
		return
	}
	s.log.Info("tgconfig", "manual refresh completed successfully")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"tgconfig": s.tgConfig.Status(),
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": s.store.GetSettings(),
		"username": s.store.AdminUsername(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var st config.Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&st); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.store.UpdateSettings(st); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.log.Info("settings", "updated global settings")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.store.GetSettings()})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	curUser := s.store.AdminUsername()
	if !s.store.VerifyAdmin(curUser, req.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password is incorrect"})
		return
	}
	if strings.TrimSpace(req.NewUsername) == "" {
		req.NewUsername = curUser
	}
	if err := s.store.UpdateAdmin(strings.TrimSpace(req.NewUsername), req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	// Issue a fresh session so the admin stays logged in
	tok, _ := s.store.CreateSession(strings.TrimSpace(req.NewUsername), 24*time.Hour)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	s.log.Info("auth", "admin credentials updated")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": strings.TrimSpace(req.NewUsername), "token": tok})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 200
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": s.log.List(level, limit)})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	s.log.Clear()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
