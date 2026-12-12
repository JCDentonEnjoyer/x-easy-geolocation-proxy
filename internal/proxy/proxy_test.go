package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/stats"
)

func TestIsACMEHTTPChallenge(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		requestURI string
		path       string
		want       bool
	}{
		{"valid GET token", "GET", "/.well-known/acme-challenge/abcDEF_123-xyz", "/.well-known/acme-challenge/abcDEF_123-xyz", true},
		{"valid HEAD token", "HEAD", "/.well-known/acme-challenge/token42", "/.well-known/acme-challenge/token42", true},
		{"invalid POST method", "POST", "/.well-known/acme-challenge/token42", "/.well-known/acme-challenge/token42", false},
		{"empty token", "GET", "/.well-known/acme-challenge/", "/.well-known/acme-challenge/", false},
		{"dot-dot traversal", "GET", "/.well-known/acme-challenge/../admin", "/admin", false},
		{"encoded dot traversal", "GET", "/.well-known/acme-challenge/%2e%2e/admin", "/.well-known/acme-challenge/../admin", false},
		{"encoded slash", "GET", "/.well-known/acme-challenge/a%2fb", "/.well-known/acme-challenge/a/b", false},
		{"nested slash", "GET", "/.well-known/acme-challenge/a/b", "/.well-known/acme-challenge/a/b", false},
		{"special chars", "GET", "/.well-known/acme-challenge/foo.php", "/.well-known/acme-challenge/foo.php", false},
		{"normal path", "GET", "/login", "/login", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.de"+tc.path, nil)
			req.RequestURI = tc.requestURI
			if got := IsACMEHTTPChallenge(req); got != tc.want {
				t.Errorf("IsACMEHTTPChallenge(%s %s) = %v, want %v", tc.method, tc.requestURI, got, tc.want)
			}
		})
	}
}

func captureClientHello(t *testing.T, serverName string, nextProtos []string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := serverConn.Read(buf)
		helloCh <- buf[:n]
		_ = serverConn.Close()
	}()

	tlsClient := tls.Client(clientConn, &tls.Config{
		ServerName:         serverName,
		NextProtos:         nextProtos,
		InsecureSkipVerify: true,
	})
	_ = tlsClient.Handshake()

	return <-helloCh
}

func TestParseTLSClientHello(t *testing.T) {
	rawNormal := captureClientHello(t, "nextcloud.example.de", []string{"h2", "http/1.1"})
	info := ParseTLSClientHello(rawNormal)
	if !info.IsTLS || info.SNI != "nextcloud.example.de" || info.IsACMETLS {
		t.Fatalf("unexpected normal ClientHello parse: %+v", info)
	}

	rawACME := captureClientHello(t, "cert.example.de", []string{"acme-tls/1"})
	infoACME := ParseTLSClientHello(rawACME)
	if !infoACME.IsTLS || infoACME.SNI != "cert.example.de" || !infoACME.IsACMETLS {
		t.Fatalf("unexpected ACME ClientHello parse: %+v", infoACME)
	}
}

func TestWriteProxyHeader(t *testing.T) {
	src := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 54321}
	dst := &net.TCPAddr{IP: net.ParseIP("10.0.0.2"), Port: 443}

	// v1 IPv4
	var b1 bytes.Buffer
	if err := WriteProxyHeader(&b1, config.ProxyProtoV1, src, dst); err != nil {
		t.Fatalf("v1 error: %v", err)
	}
	wantV1 := "PROXY TCP4 203.0.113.10 10.0.0.2 54321 443\r\n"
	if b1.String() != wantV1 {
		t.Errorf("v1 = %q, want %q", b1.String(), wantV1)
	}

	// v2 IPv4
	var b2 bytes.Buffer
	if err := WriteProxyHeader(&b2, config.ProxyProtoV2, src, dst); err != nil {
		t.Fatalf("v2 error: %v", err)
	}
	raw := b2.Bytes()
	if len(raw) != 28 {
		t.Fatalf("v2 IPv4 len = %d, want 28", len(raw))
	}
	if !bytes.Equal(raw[:12], proxyV2Sig) || raw[12] != 0x21 || raw[13] != 0x11 {
		t.Fatalf("invalid v2 header prefix: %x", raw[:14])
	}
	if binary.BigEndian.Uint16(raw[14:16]) != 12 {
		t.Fatalf("invalid v2 addr len: %d", binary.BigEndian.Uint16(raw[14:16]))
	}
	if binary.BigEndian.Uint16(raw[24:26]) != 54321 || binary.BigEndian.Uint16(raw[26:28]) != 443 {
		t.Fatalf("invalid v2 ports")
	}
}

func TestHTTPProxyEndToEnd(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	// Mock Nginx Proxy Manager HTTP upstream
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("X-Upstream-Host-Seen", r.Host)
		w.Header().Set("X-Upstream-Path-Seen", r.URL.Path)
		w.Header().Set("X-Upstream-RealIP-Seen", r.Header.Get("X-Real-IP"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK from NPM"))
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, err := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	cfg := cfgMgr.Get()
	cfg.Enabled = true
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"DE"}
	cfg.BlockActionHTTP = config.BlockAction403
	cfg.HostRules = []config.HostRule{
		{ID: "hr-us", Host: "us-app.example.com", Enabled: true, Mode: config.ModeAllowlist, Countries: []string{"US"}},
	}
	cfg.AllowLetsEncrypt = true
	cfg.AllowPrivateIPs = false
	cfg.TrustProxyHeaders = true // allow test to simulate arbitrary public IPs via X-Forwarded-For
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPPort = uPort
	if _, err := cfgMgr.Update(cfg); err != nil {
		t.Fatalf("Update config: %v", err)
	}

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile)
	st := stats.NewStore()
	httpProxy := NewHTTPProxy(80, cfgMgr, geoSvc, st)

	proxySrv := httptest.NewServer(httpProxy)
	defer proxySrv.Close()

	client := proxySrv.Client()

	// 1. Blocked US IP requesting normal page -> 403
	req1, _ := http.NewRequest("GET", proxySrv.URL+"/dashboard", nil)
	req1.Host = "app.meinedomain.de"
	req1.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("req1 error: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Errorf("US IP /dashboard expected 403, got %d", resp1.StatusCode)
	}
	if upstreamHits != 0 {
		t.Errorf("upstream should not be hit for blocked request, hits=%d", upstreamHits)
	}

	// 2. Blocked US IP requesting Let's Encrypt HTTP-01 challenge -> 200 (BYPASS!)
	req2, _ := http.NewRequest("GET", proxySrv.URL+"/.well-known/acme-challenge/LetSEncrypt_Token-123", nil)
	req2.Host = "app.meinedomain.de"
	req2.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("req2 error: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "OK from NPM" {
		t.Errorf("ACME bypass expected 200 OK from NPM, got %d %q", resp2.StatusCode, string(body2))
	}
	if resp2.Header.Get("X-Upstream-Host-Seen") != "app.meinedomain.de" {
		t.Errorf("expected preserved Host header, got %q", resp2.Header.Get("X-Upstream-Host-Seen"))
	}

	// 3. Blocked US IP trying path traversal via ACME prefix -> 403
	req3, _ := http.NewRequest("GET", proxySrv.URL+"/.well-known/acme-challenge/%2e%2e/secret", nil)
	req3.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("req3 error: %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Errorf("ACME traversal expected 403, got %d", resp3.StatusCode)
	}

	// 4. Allowed German IP (193.99.144.80) requesting normal page -> 200
	req4, _ := http.NewRequest("GET", proxySrv.URL+"/hello", nil)
	req4.Host = "app.meinedomain.de"
	req4.Header.Set("X-Forwarded-For", "193.99.144.80")
	resp4, err := client.Do(req4)
	if err != nil {
		t.Fatalf("req4 error: %v", err)
	}
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusOK {
		t.Errorf("DE IP /hello expected 200, got %d", resp4.StatusCode)
	}
	if resp4.Header.Get("X-Upstream-RealIP-Seen") != "193.99.144.80" {
		t.Errorf("expected X-Real-IP=193.99.144.80, got %q", resp4.Header.Get("X-Upstream-RealIP-Seen"))
	}

	// 5. US IP requesting host with per-host rule allowing US -> 200 OK
	req5, _ := http.NewRequest("GET", proxySrv.URL+"/us-only", nil)
	req5.Host = "us-app.example.com"
	req5.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp5, err := client.Do(req5)
	if err != nil {
		t.Fatalf("req5 error: %v", err)
	}
	_ = resp5.Body.Close()
	if resp5.StatusCode != http.StatusOK {
		t.Errorf("US IP on us-app.example.com expected 200 via host rule, got %d", resp5.StatusCode)
	}

	// Verify counters
	sum := st.Summary()
	if sum.TotalBlocked != 2 || sum.TotalACMEBypassed != 1 || sum.TotalAllowed != 2 {
		t.Errorf("unexpected stats summary: %+v", sum)
	}

	// 6. Default BlockActionDrop silently drops TCP connection for blocked request
	cfg.BlockActionHTTP = config.BlockActionDrop
	_, _ = cfgMgr.Update(cfg)
	reqDrop, _ := http.NewRequest("GET", proxySrv.URL+"/dropped", nil)
	reqDrop.Host = "app.meinedomain.de"
	reqDrop.Header.Set("X-Forwarded-For", "8.8.8.8")
	if _, err := client.Do(reqDrop); err == nil {
		t.Errorf("expected connection error when BlockActionHTTP=drop, got nil")
	}
}

func TestTCPProxyTLSPassthroughAndALPNBypass(t *testing.T) {
	// Mock HTTPS upstream (like Nginx Proxy Manager with its own TLS cert, also accepting acme-tls/1 for ALPN test)
	tlsUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TLS-PASSTHROUGH-OK"))
	}))
	tlsUpstream.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1", "acme-tls/1"},
	}
	tlsUpstream.StartTLS()
	defer tlsUpstream.Close()

	u, _ := url.Parse(tlsUpstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, err := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	cfg := cfgMgr.Get()
	cfg.Enabled = true
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"DE"}
	cfg.AllowPrivateIPs = true // 127.0.0.1 is private -> allowed first
	cfg.AllowLetsEncrypt = true
	cfg.AllowLetsEncryptTLS = true
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPSPort = uPort
	_, _ = cfgMgr.Update(cfg)

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), "")
	st := stats.NewStore()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tcpProxy := NewTCPProxy(443, cfgMgr, geoSvc, st)
	go func() {
		_ = tcpProxy.Serve(ln)
	}()
	defer tcpProxy.Close()

	// 1. Allowed client -> full TLS passthrough succeeds & SNI logged
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "secure.meinedomain.de",
				InsecureSkipVerify: true,
			},
		},
	}
	resp, err := httpClient.Get("https://" + ln.Addr().String() + "/ping")
	if err != nil {
		t.Fatalf("allowed TLS passthrough failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "TLS-PASSTHROUGH-OK" {
		t.Fatalf("unexpected TLS body: %q", string(body))
	}

	logs := st.Logs("allowed", 10)
	if len(logs) == 0 || logs[0].Host != "secure.meinedomain.de" {
		t.Errorf("expected SNI 'secure.meinedomain.de' in log, got %+v", logs)
	}

	// 2. Disable AllowPrivateIPs so 127.0.0.1 is now BLOCKED (unknown country)
	// Close pooled keep-alive connection so a fresh TCP connection is evaluated by TCPProxy
	httpClient.CloseIdleConnections()
	cfg.AllowPrivateIPs = false
	cfg.AllowUnknownCountry = false
	_, _ = cfgMgr.Update(cfg)

	_, err = httpClient.Get("https://" + ln.Addr().String() + "/should-fail")
	if err == nil {
		t.Fatalf("expected blocked TLS connection to fail, but succeeded")
	}

	// 3. Same blocked IP, but presenting ALPN "acme-tls/1" -> BYPASSES geo-block and reaches upstream!
	acmeConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "acme.meinedomain.de",
		NextProtos:         []string{"acme-tls/1"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("expected acme-tls/1 ALPN bypass to succeed handshake with upstream, got: %v", err)
	}
	_ = acmeConn.Close()

	acmeLogs := st.Logs("bypass_acme", 10)
	if len(acmeLogs) == 0 || !strings.Contains(acmeLogs[0].Reason, "letsencrypt_tls_alpn") {
		t.Errorf("expected letsencrypt_tls_alpn in bypass logs, got %+v", acmeLogs)
	}

	// 4. Per-host SNI rule bypasses global block on HTTPS port 443
	cfg.HostRules = []config.HostRule{
		{ID: "sni-open", Host: "open-sni.example.com", Enabled: true, Mode: config.ModeBypass},
	}
	_, _ = cfgMgr.Update(cfg)

	sniClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "open-sni.example.com",
				InsecureSkipVerify: true,
			},
		},
	}
	respSNI, err := sniClient.Get("https://" + ln.Addr().String() + "/sni-ok")
	if err != nil {
		t.Fatalf("expected SNI host rule bypass to succeed on port 443, got: %v", err)
	}
	_ = respSNI.Body.Close()
}
