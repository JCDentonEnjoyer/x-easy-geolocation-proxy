package proxy

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/security"
	"easy-geoblock-proxy/internal/stats"
)

const (
	defaultMaxHTTPConns = 4096
	maxHTTPHeaderBytes  = 64 << 10 // 64 KB cap against header-flood attacks
)

// HTTPProxy handles incoming HTTP (Port 80) traffic with GeoIP filtering
// and automatic Let's Encrypt HTTP-01 challenge bypass.
type HTTPProxy struct {
	cfgMgr    *config.Manager
	geo       *geoip.Service
	stats     *stats.Store
	banner    *security.AutoBanner
	threats   *security.ThreatService
	port      int
	maxConns  int
	transport *http.Transport
	server    *http.Server
}

// SetSecurity attaches optional Auto-Ban and Threat/Tor list services to the HTTP proxy.
func (p *HTTPProxy) SetSecurity(banner *security.AutoBanner, threats *security.ThreatService) {
	p.banner = banner
	p.threats = threats
}

func autoBanConfigFrom(cfg config.Config) security.AutoBanSettings {
	return security.AutoBanSettings{
		Enabled:        cfg.AutoBanEnabled,
		Scanners:       cfg.AutoBanScanners,
		Errors:         cfg.AutoBanErrors,
		Burst:          cfg.AutoBanBurst,
		ErrorThreshold: cfg.AutoBanErrorThreshold,
		BurstThreshold: cfg.AutoBanBurstThreshold,
		WindowSec:      cfg.AutoBanWindowSec,
		DurationMin:    cfg.AutoBanDurationMin,
	}
}

// NewHTTPProxy constructs an HTTP reverse proxy on listenPort.
func NewHTTPProxy(listenPort int, cfgMgr *config.Manager, geo *geoip.Service, st *stats.Store) *HTTPProxy {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}

	p := &HTTPProxy{
		cfgMgr:    cfgMgr,
		geo:       geo,
		stats:     st,
		port:      listenPort,
		maxConns:  defaultMaxHTTPConns,
		transport: transport,
	}

	p.server = &http.Server{
		Addr:              fmt.Sprintf(":%d", listenPort),
		Handler:           p,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}

	return p
}

// ListenAndServe starts the HTTP proxy listener with bounded concurrent connections.
func (p *HTTPProxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.port))
	if err != nil {
		return err
	}
	log.Printf("[HTTP] Geo-Proxy listening on port %d (max concurrent conns: %d)", p.port, p.maxConns)
	return p.Serve(newLimitListener(ln, p.maxConns))
}

// Serve accepts incoming connections on a custom listener (useful for testing).
func (p *HTTPProxy) Serve(ln net.Listener) error {
	err := p.server.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully closes the HTTP proxy.
func (p *HTTPProxy) Shutdown(ctx context.Context) error {
	return p.server.Shutdown(ctx)
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.stats.IncActive()
	defer p.stats.DecActive()

	// Reject proxy tunneling / reflection methods immediately on port 80
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("405 Method Not Allowed\n"))
		return
	}

	// Reject malformed Host headers or absolute-URI Host mismatches (prevents host-routing confusion)
	if !isSafeHTTPHost(r) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("400 Bad Request - Invalid Host header\n"))
		return
	}

	rules := p.cfgMgr.Rules()
	clientAddr := ExtractClientIP(r, rules.Config.TrustProxyHeaders)
	lookup := p.geo.Lookup(clientAddr)

	// 1. Let's Encrypt HTTP-01 bypass takes top priority
	if rules.Config.AllowLetsEncrypt && IsACMEHTTPChallenge(r) {
		p.stats.Record(stats.LogEntry{
			Protocol:    "HTTP",
			Port:        p.port,
			ClientIP:    clientAddr.String(),
			CountryCode: lookup.CountryCode,
			Host:        r.Host,
			Path:        r.URL.Path,
			Action:      "bypass_acme",
			Reason:      "letsencrypt_http01",
		})
		// Strict RFC 8555 defense-in-depth: drop request body and strip all client headers
		// except minimal safe read-only headers (blocks X-Original-URL, X-Rewrite-URL, Cookie, Authorization, Upgrade)
		r.Body = http.NoBody
		r.ContentLength = 0
		r.Header = sanitizeACMEHeaders(r.Header)
		p.forward(w, r, rules.Config, clientAddr, nil)
		return
	}

	exempt := rules.IsExemptFromExtraSecurity(clientAddr)
	abCfg := autoBanConfigFrom(rules.Config)

	// 2. Additional Security modules (when proxy is enabled and IP is not explicitly allowlisted / private LAN)
	if rules.Config.Enabled && !exempt {
		if p.banner != nil && abCfg.Enabled {
			if banned, _ := p.banner.IsBanned(clientAddr); banned {
				p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "auto_banned", "")
				return
			}
			if abCfg.Burst && p.banner.RecordConnection(clientAddr, lookup.CountryCode, abCfg) {
				p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "auto_ban_burst", "")
				return
			}
		}
		if p.threats != nil && rules.Config.BlockThreatIPs && p.threats.IsThreatIP(clientAddr) {
			p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "threat_ip_blocked", "")
			return
		}
		if p.threats != nil && rules.Config.BlockTorExits && p.threats.IsTorExit(clientAddr) {
			p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "tor_exit_blocked", "")
			return
		}
		if rules.Config.BlockDirectIP && config.IsLiteralIPHost(r.Host) {
			p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "direct_ip_blocked", "")
			return
		}
	}

	// 3. Fail-closed guard for HTTP/1.0 requests omitting Host when any host rule would block this client
	if strings.TrimSpace(r.Host) == "" && rules.HasActiveHostRules() && rules.AnyHostRuleWouldBlock(clientAddr, lookup.CountryCode) {
		p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, "host_required_blocked", "")
		return
	}

	// 4. Evaluate GeoIP, IP, and per-host rules
	decision := rules.EvaluateForHost(clientAddr, lookup.CountryCode, r.Host)
	if !decision.Allowed {
		p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, decision.Reason, decision.MatchedHost)
		return
	}

	// 5. Port 80 HTTP exploit/scanner trap (runs before forwarding so probes never reach upstream)
	if rules.Config.Enabled && !exempt && p.banner != nil && abCfg.Enabled && abCfg.Scanners {
		if security.IsHTTPScannerProbe(r.URL.Path, r.RequestURI) {
			reason := "scanner_probe_blocked"
			if p.banner.RecordScannerHit(clientAddr, lookup.CountryCode, abCfg) {
				reason = "auto_ban_scanner"
			}
			p.recordAndRejectHTTP(w, r, rules.Config, clientAddr, lookup.CountryCode, reason, "")
			return
		}
	}

	// 6. Allowed -> Forward to upstream reverse proxy (with optional 401/403/404 Auto-Ban tracking)
	p.stats.Record(stats.LogEntry{
		Protocol:    "HTTP",
		Port:        p.port,
		ClientIP:    clientAddr.String(),
		CountryCode: lookup.CountryCode,
		Host:        r.Host,
		Path:        r.URL.Path,
		Action:      "allowed",
		Reason:      decision.Reason,
		MatchedHost: decision.MatchedHost,
	})

	var onStatus func(int)
	if rules.Config.Enabled && !exempt && p.banner != nil && abCfg.Enabled && abCfg.Errors {
		onStatus = func(code int) {
			if code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound {
				p.banner.RecordHTTPError(clientAddr, lookup.CountryCode, abCfg)
			}
		}
	}

	p.forward(w, r, rules.Config, clientAddr, onStatus)
}

func (p *HTTPProxy) recordAndRejectHTTP(w http.ResponseWriter, r *http.Request, cfg config.Config, clientAddr netip.Addr, cc, reason, matchedHost string) {
	p.stats.Record(stats.LogEntry{
		Protocol:    "HTTP",
		Port:        p.port,
		ClientIP:    clientAddr.String(),
		CountryCode: cc,
		Host:        r.Host,
		Path:        r.URL.Path,
		Action:      "blocked",
		Reason:      reason,
		MatchedHost: matchedHost,
	})
	p.rejectHTTP(w, cfg)
}

func (p *HTTPProxy) rejectHTTP(w http.ResponseWriter, cfg config.Config) {
	if cfg.BlockActionHTTP == config.BlockActionDrop {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("403 Forbidden - Access denied by GeoBlock policy\n"))
}

// sanitizeACMEHeaders retains only the minimal headers an RFC 8555 HTTP-01 validation server needs,
// stripping Cookie, Authorization, Upgrade, X-Original-URL, X-Rewrite-URL, Range, etc.
func sanitizeACMEHeaders(in http.Header) http.Header {
	out := make(http.Header, 4)
	for _, key := range []string{"User-Agent", "Accept", "Accept-Encoding"} {
		if v := in.Get(key); v != "" {
			out.Set(key, v)
		}
	}
	return out
}

func (p *HTTPProxy) forward(w http.ResponseWriter, r *http.Request, cfg config.Config, clientAddr netip.Addr, onStatus func(int)) {
	upstreamAddr := net.JoinHostPort(cfg.UpstreamHost, strconv.Itoa(cfg.UpstreamHTTPPort))
	origHost := r.Host

	rp := &httputil.ReverseProxy{
		Transport: p.transport,
		ModifyResponse: func(resp *http.Response) error {
			if onStatus != nil && resp != nil {
				onStatus(resp.StatusCode)
			}
			return nil
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = upstreamAddr
			pr.Out.Host = origHost

			// Preserve or sanitize client IP & proto headers for downstream reverse proxy
			if clientAddr.IsValid() {
				ipStr := clientAddr.String()
				if cfg.TrustProxyHeaders {
					if priors := pr.In.Header.Values("X-Forwarded-For"); len(priors) > 0 {
						pr.Out.Header.Set("X-Forwarded-For", strings.Join(priors, ", ")+", "+ipStr)
					} else {
						pr.Out.Header.Set("X-Forwarded-For", ipStr)
					}
					pr.Out.Header.Set("X-Real-IP", ipStr)
					if pr.In.Header.Get("X-Forwarded-Proto") == "" {
						pr.Out.Header.Set("X-Forwarded-Proto", "http")
					}
				} else {
					// Untrusted direct client: overwrite/strip all spoofable proxy headers
					pr.Out.Header.Set("X-Forwarded-For", ipStr)
					pr.Out.Header.Set("X-Real-IP", ipStr)
					pr.Out.Header.Set("X-Forwarded-Proto", "http")
					pr.Out.Header.Set("X-Forwarded-Port", strconv.Itoa(p.port))
					pr.Out.Header.Del("Forwarded")
					pr.Out.Header.Del("X-Forwarded-Host")
					pr.Out.Header.Del("CF-Connecting-IP")
					pr.Out.Header.Del("True-Client-IP")
					pr.Out.Header.Del("X-Client-IP")
					pr.Out.Header.Del("X-Original-Forwarded-For")
				}
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			log.Printf("[HTTP] Upstream error (%s): %v", upstreamAddr, err)
			rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = rw.Write([]byte("502 Bad Gateway - Upstream proxy unreachable\n"))
		},
	}

	rp.ServeHTTP(w, r)
}

// isSafeHTTPHost validates the Host header strictly against RFC 3986 host[:port] syntax
// and prevents absolute-URI vs Host discrepancy smuggling.
func isSafeHTTPHost(r *http.Request) bool {
	if r.Host != "" && !isValidHTTPHostValue(r.Host) {
		return false
	}
	if r.URL != nil && r.URL.Host != "" {
		if !isValidHTTPHostValue(r.URL.Host) {
			return false
		}
		if r.Host != "" && config.NormalizeHost(r.URL.Host) != config.NormalizeHost(r.Host) {
			return false
		}
	}
	return true
}

func isValidHTTPHostValue(raw string) bool {
	if len(raw) == 0 || len(raw) > 260 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '@', '?', '#', ',', ';', '\'', '"', '<', '>':
			return false
		}
	}

	var hostPart string
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			hostPart = raw[1 : len(raw)-1]
			addr, err := netip.ParseAddr(hostPart)
			return err == nil && addr.Is6()
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return false
		}
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
		addr, err := netip.ParseAddr(h)
		return err == nil && addr.Is6()
	}

	if strings.Contains(raw, ":") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return false
		}
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
		hostPart = h
	} else {
		hostPart = raw
	}

	if addr, err := netip.ParseAddr(hostPart); err == nil && addr.Is4() {
		return true
	}
	return isValidDNSName(hostPart)
}

// ExtractClientIP resolves the client IP from r.RemoteAddr, optionally honoring
// X-Forwarded-For / X-Real-IP when trustProxyHeaders is enabled.
// When trusting X-Forwarded-For, entries across all XFF headers are evaluated right-to-left
// (picking the rightmost non-private IP) so clients cannot spoof a country by prepending fake leftmost IPs.
func ExtractClientIP(r *http.Request, trustProxyHeaders bool) netip.Addr {
	if trustProxyHeaders {
		var candidates []netip.Addr
		for _, hdr := range r.Header.Values("X-Forwarded-For") {
			for _, part := range strings.Split(hdr, ",") {
				if addr, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
					candidates = append(candidates, addr.Unmap())
				}
			}
		}
		for i := len(candidates) - 1; i >= 0; i-- {
			if !config.IsPrivateIP(candidates[i]) {
				return candidates[i]
			}
		}
		if len(candidates) > 0 {
			return candidates[len(candidates)-1]
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil {
				return addr.Unmap()
			}
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
