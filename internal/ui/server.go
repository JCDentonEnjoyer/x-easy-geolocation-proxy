package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/proxy"
	"easy-geoblock-proxy/internal/security"
	"easy-geoblock-proxy/internal/stats"
)

//go:embed web/*
var webFiles embed.FS

const (
	sessionCookieName = "egp_session"
	sessionDuration   = 24 * time.Hour
	maxJSONBodyBytes  = 1 * 1024 * 1024
)

type loginAttempt struct {
	count       int
	windowStart time.Time
}

// Server serves the embedded Web UI and JSON REST API on the management port.
type Server struct {
	port          int
	adminPassword string
	cfgMgr        *config.Manager
	geo           *geoip.Service
	stats         *stats.Store
	banner        *security.AutoBanner
	threats       *security.ThreatService
	httpServer    *http.Server

	sessMu   sync.RWMutex
	sessions map[string]time.Time

	rlMu     sync.Mutex
	attempts map[string]*loginAttempt
}

// SetSecurity attaches optional Auto-Ban and Threat/Tor list services to the UI server.
func (s *Server) SetSecurity(banner *security.AutoBanner, threats *security.ThreatService) {
	s.banner = banner
	s.threats = threats
}

// NewServer creates a new Web UI & API server.
func NewServer(port int, adminPassword string, cfgMgr *config.Manager, geo *geoip.Service, st *stats.Store) *Server {
	s := &Server{
		port:          port,
		adminPassword: adminPassword,
		cfgMgr:        cfgMgr,
		geo:           geo,
		stats:         st,
		sessions:      make(map[string]time.Time),
		attempts:      make(map[string]*loginAttempt),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	mux.HandleFunc("GET /api/config", s.requireAuth(s.handleGetConfig))
	mux.HandleFunc("PUT /api/config", s.requireAuth(s.handlePutConfig))
	mux.HandleFunc("GET /api/stats", s.requireAuth(s.handleGetStats))
	mux.HandleFunc("POST /api/stats/reset", s.requireAuth(s.handleResetStats))
	mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleGetLogs))
	mux.HandleFunc("POST /api/test-ip", s.requireAuth(s.handleTestIP))
	mux.HandleFunc("POST /api/test-upstream", s.requireAuth(s.handleTestUpstream))
	mux.HandleFunc("GET /api/geoip/info", s.requireAuth(s.handleGeoIPInfo))
	mux.HandleFunc("POST /api/geoip/update", s.requireAuth(s.handleGeoIPUpdate))
	mux.HandleFunc("POST /api/geoip/upload", s.requireAuth(s.handleGeoIPUpload))
	mux.HandleFunc("GET /api/security/status", s.requireAuth(s.handleSecurityStatus))
	mux.HandleFunc("POST /api/security/unban", s.requireAuth(s.handleSecurityUnban))
	mux.HandleFunc("POST /api/security/clear-bans", s.requireAuth(s.handleSecurityClearBans))
	mux.HandleFunc("POST /api/security/update-threats", s.requireAuth(s.handleSecurityUpdateThreats))

	subFS, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(fmt.Errorf("embed web fs: %w", err))
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/", fileServer)

	s.httpServer = &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	return s
}

// Handler exposes the underlying HTTP handler (useful for tests).
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// ListenAndServe starts the UI HTTP server.
func (s *Server) ListenAndServe() error {
	authMode := "no authentication"
	if s.adminPassword != "" {
		authMode = "password auth enabled"
	}
	log.Printf("[UI] Web UI listening on port %d (%s)", s.port, authMode)
	err := s.httpServer.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops the UI server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// Cross-origin CSRF protection on all state-changing API routes (protects even when ADMIN_PASSWORD is empty)
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cross-site request blocked"})
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cross-origin request blocked"})
					return
				}
			} else if referer := r.Header.Get("Referer"); referer != "" {
				u, err := url.Parse(referer)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cross-origin referer blocked"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authRequired() bool {
	return s.adminPassword != ""
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if !s.authRequired() {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}

	s.sessMu.RLock()
	exp, ok := s.sessions[c.Value]
	s.sessMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
		return false
	}
	return true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	info := s.geo.Info()
	cfg := s.cfgMgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"enabled":      cfg.Enabled,
		"geoip_loaded": info.Loaded,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	authed := s.isAuthenticated(r)
	writeJSON(w, http.StatusOK, map[string]bool{
		"auth_required":    s.authRequired(),
		"authenticated":    authed,
		"default_password": authed && s.adminPassword == "changeme",
	})
}

func (s *Server) checkRateLimit(ip string) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()

	att, ok := s.attempts[ip]
	if !ok {
		return true
	}
	if time.Since(att.windowStart) > 5*time.Minute {
		delete(s.attempts, ip)
		return true
	}
	return att.count < 10
}

func (s *Server) recordFailedLogin(ip string) {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()

	now := time.Now()
	// Bound rate-limiter map size strictly against distributed memory exhaustion
	if len(s.attempts) >= 2000 {
		for k, v := range s.attempts {
			if now.Sub(v.windowStart) > 5*time.Minute {
				delete(s.attempts, k)
			}
		}
		if len(s.attempts) >= 2000 {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range s.attempts {
				if oldestKey == "" || v.windowStart.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.windowStart
				}
			}
			if oldestKey != "" {
				delete(s.attempts, oldestKey)
			}
		}
	}
	att, ok := s.attempts[ip]
	if !ok || now.Sub(att.windowStart) > 5*time.Minute {
		s.attempts[ip] = &loginAttempt{count: 1, windowStart: now}
		return
	}
	att.count++
}

func (s *Server) clearFailedLogin(ip string) {
	s.rlMu.Lock()
	delete(s.attempts, ip)
	s.rlMu.Unlock()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authRequired() {
		writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
		return
	}

	clientIP := proxy.ExtractClientIP(r, false).String()
	if !s.checkRateLimit(clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "Too many failed login attempts. Try again in 5 minutes.",
		})
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		return
	}

	if subtle.ConstantTimeCompare([]byte(body.Password), []byte(s.adminPassword)) != 1 {
		s.recordFailedLogin(clientIP)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid password"})
		return
	}

	s.clearFailedLogin(clientIP)

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Session creation error"})
		return
	}
	token := hex.EncodeToString(tokenBytes)

	s.sessMu.Lock()
	// Prune expired sessions and cap total active sessions
	now := time.Now()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 100 {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range s.sessions {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
			}
		}
		if oldestKey != "" {
			delete(s.sessions, oldestKey)
		}
	}
	s.sessions[token] = now.Add(sessionDuration)
	s.sessMu.Unlock()

	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionDuration.Seconds()),
	})

	writeJSON(w, http.StatusOK, map[string]bool{
		"authenticated":    true,
		"default_password": s.adminPassword == "changeme",
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cfgMgr.Get())
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var cfg config.Config
	if err := decodeJSON(r, &cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}
	updated, err := s.cfgMgr.Update(cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	log.Printf("[UI] Configuration updated (enabled=%v, mode=%s, countries=%v, host_rules=%d, upstream=%s:%d/%d)",
		updated.Enabled, updated.Mode, updated.Countries, len(updated.HostRules), updated.UpstreamHost, updated.UpstreamHTTPPort, updated.UpstreamHTTPSPort)

	// Automatically fetch threat / Tor lists in background the first time they are enabled
	if s.threats != nil {
		info := s.threats.Info()
		needThreat := updated.BlockThreatIPs && !info.ThreatLoaded
		needTor := updated.BlockTorExits && !info.TorLoaded
		if needThreat || needTor {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				if _, uerr := s.threats.Update(ctx, needThreat, needTor); uerr != nil {
					log.Printf("[Security] Background threat list bootstrap warning: %v", uerr)
				}
			}()
		}
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) securityStatusPayload() map[string]any {
	bans := []security.BanEntry{}
	if s.banner != nil {
		bans = s.banner.ActiveBans()
	}
	var tInfo security.ThreatListInfo
	if s.threats != nil {
		tInfo = s.threats.Info()
	}
	return map[string]any{
		"active_bans": bans,
		"threats":     tInfo,
	}
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":  s.stats.Summary(),
		"geoip":    s.geo.Info(),
		"security": s.securityStatusPayload(),
	})
}

func (s *Server) handleSecurityStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.securityStatusPayload())
}

func (s *Server) handleSecurityUnban(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(r, &body); err != nil || strings.TrimSpace(body.IP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing IP address"})
		return
	}
	if s.banner != nil {
		s.banner.Unban(body.IP)
	}
	writeJSON(w, http.StatusOK, s.securityStatusPayload())
}

func (s *Server) handleSecurityClearBans(w http.ResponseWriter, r *http.Request) {
	if s.banner != nil {
		s.banner.Clear()
	}
	writeJSON(w, http.StatusOK, s.securityStatusPayload())
}

func (s *Server) handleSecurityUpdateThreats(w http.ResponseWriter, r *http.Request) {
	if s.threats == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Threat service unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	info, err := s.threats.Update(ctx, true, true)
	if err != nil {
		log.Printf("[Security] Manual threat list update finished with warning: %v", err)
		writeJSON(w, http.StatusOK, map[string]any{
			"threats": info,
			"warning": err.Error(),
		})
		return
	}
	log.Printf("[Security] Threat lists updated: attackers=%d+%d (%s), tor=%d (%s)",
		info.ThreatIPCount, info.ThreatCIDRCount, info.ThreatSource, info.TorIPCount, info.TorSource)
	writeJSON(w, http.StatusOK, map[string]any{
		"threats": info,
	})
}

func (s *Server) handleResetStats(w http.ResponseWriter, r *http.Request) {
	s.stats.Reset()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 200
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": s.stats.Logs(action, limit),
	})
}

func (s *Server) handleTestIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP   string `json:"ip"`
		Host string `json:"host"`
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	rawIP := strings.TrimSpace(req.IP)
	var addr netip.Addr
	if rawIP == "" {
		addr = proxy.ExtractClientIP(r, s.cfgMgr.Get().TrustProxyHeaders)
	} else {
		parsed, err := netip.ParseAddr(rawIP)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid IP address: " + rawIP})
			return
		}
		addr = parsed.Unmap()
	}

	rules := s.cfgMgr.Rules()
	lookup := s.geo.Lookup(addr)

	acmeBypass := false
	testPath := strings.TrimSpace(req.Path)
	if testPath != "" && rules.Config.AllowLetsEncrypt {
		dummyReq, err := http.NewRequest(http.MethodGet, "http://example.local"+testPath, nil)
		if err == nil {
			dummyReq.RequestURI = testPath
			acmeBypass = proxy.IsACMEHTTPChallenge(dummyReq)
		}
	}

	if acmeBypass {
		writeJSON(w, http.StatusOK, map[string]any{
			"ip":           addr.String(),
			"host":         config.NormalizeHost(req.Host),
			"is_private":   config.IsPrivateIP(addr),
			"country_code": lookup.CountryCode,
			"country_name": lookup.CountryName,
			"allowed":      true,
			"acme_bypass":  true,
			"reason":       "letsencrypt_http01",
		})
		return
	}

	// Simulate Additional Security modules when enabled and client is not exempt
	if rules.Config.Enabled && !rules.IsExemptFromExtraSecurity(addr) {
		if s.banner != nil && rules.Config.AutoBanEnabled {
			if banned, _ := s.banner.IsBanned(addr); banned {
				writeJSON(w, http.StatusOK, map[string]any{
					"ip": addr.String(), "host": config.NormalizeHost(req.Host), "is_private": config.IsPrivateIP(addr),
					"country_code": lookup.CountryCode, "country_name": lookup.CountryName,
					"allowed": false, "acme_bypass": false, "reason": "auto_banned",
				})
				return
			}
		}
		if s.threats != nil && rules.Config.BlockThreatIPs && s.threats.IsThreatIP(addr) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ip": addr.String(), "host": config.NormalizeHost(req.Host), "is_private": config.IsPrivateIP(addr),
				"country_code": lookup.CountryCode, "country_name": lookup.CountryName,
				"allowed": false, "acme_bypass": false, "reason": "threat_ip_blocked",
			})
			return
		}
		if s.threats != nil && rules.Config.BlockTorExits && s.threats.IsTorExit(addr) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ip": addr.String(), "host": config.NormalizeHost(req.Host), "is_private": config.IsPrivateIP(addr),
				"country_code": lookup.CountryCode, "country_name": lookup.CountryName,
				"allowed": false, "acme_bypass": false, "reason": "tor_exit_blocked",
			})
			return
		}
		if rules.Config.BlockDirectIP && req.Host != "" && config.IsLiteralIPHost(req.Host) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ip": addr.String(), "host": config.NormalizeHost(req.Host), "is_private": config.IsPrivateIP(addr),
				"country_code": lookup.CountryCode, "country_name": lookup.CountryName,
				"allowed": false, "acme_bypass": false, "reason": "direct_ip_blocked",
			})
			return
		}
		if rules.Config.AutoBanEnabled && rules.Config.AutoBanScanners && testPath != "" && security.IsHTTPScannerProbe(testPath, testPath) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ip": addr.String(), "host": config.NormalizeHost(req.Host), "is_private": config.IsPrivateIP(addr),
				"country_code": lookup.CountryCode, "country_name": lookup.CountryName,
				"allowed": false, "acme_bypass": false, "reason": "scanner_probe_blocked",
			})
			return
		}
	}

	decision := rules.EvaluateForHost(addr, lookup.CountryCode, req.Host)
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":           addr.String(),
		"host":         config.NormalizeHost(req.Host),
		"matched_host": decision.MatchedHost,
		"is_private":   config.IsPrivateIP(addr),
		"country_code": lookup.CountryCode,
		"country_name": lookup.CountryName,
		"allowed":      decision.Allowed,
		"acme_bypass":  false,
		"reason":       decision.Reason,
	})
}

func (s *Server) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host      string `json:"host"`
		HTTPPort  int    `json:"http_port"`
		HTTPSPort int    `json:"https_port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	cfg := s.cfgMgr.Get()
	if strings.TrimSpace(req.Host) == "" {
		req.Host = cfg.UpstreamHost
	}
	if req.HTTPPort == 0 {
		req.HTTPPort = cfg.UpstreamHTTPPort
	}
	if req.HTTPSPort == 0 {
		req.HTTPSPort = cfg.UpstreamHTTPSPort
	}

	if req.HTTPPort < 1 || req.HTTPPort > 65535 || req.HTTPSPort < 1 || req.HTTPSPort > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Upstream ports must be between 1 and 65535"})
		return
	}

	type probeResult struct {
		Target    string `json:"target"`
		Reachable bool   `json:"reachable"`
		LatencyMs int64  `json:"latency_ms"`
		Error     string `json:"error,omitempty"`
	}

	probe := func(host string, port int) probeResult {
		target := net.JoinHostPort(host, strconv.Itoa(port))
		start := time.Now()
		conn, err := net.DialTimeout("tcp", target, 3*time.Second)
		ms := time.Since(start).Milliseconds()
		if err != nil {
			return probeResult{Target: target, Reachable: false, LatencyMs: ms, Error: err.Error()}
		}
		_ = conn.Close()
		return probeResult{Target: target, Reachable: true, LatencyMs: ms}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"http":  probe(req.Host, req.HTTPPort),
		"https": probe(req.Host, req.HTTPSPort),
	})
}

func (s *Server) handleGeoIPInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.geo.Info())
}

func (s *Server) handleGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	info, err := s.geo.Update(ctx, cfg.GeoIPCustomURL)
	if err != nil {
		log.Printf("[GeoIP] Update failed: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	log.Printf("[GeoIP] Database updated: %s (%s, %d bytes)", info.Source, info.BuildDate, info.SizeBytes)
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleGeoIPUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, geoip.MaxDownloadSize+1024*1024)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "File upload failed: " + err.Error()})
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing 'file' field"})
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, geoip.MaxDownloadSize+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Read error: " + err.Error()})
		return
	}
	if len(data) > geoip.MaxDownloadSize {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "File too large (max 100 MB)"})
		return
	}

	safeName := filepath.Base(header.Filename)
	safeName = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, safeName)
	if safeName == "" || safeName == "." || safeName == "/" {
		safeName = "upload.mmdb"
	}

	info, err := s.geo.SaveAndLoad(data, "Manual upload ("+safeName+")")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	log.Printf("[GeoIP] Manual database loaded: %s (%d bytes)", safeName, info.SizeBytes)
	writeJSON(w, http.StatusOK, info)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBodyBytes))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
