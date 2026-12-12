package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/security"
	"easy-geoblock-proxy/internal/stats"
)

func TestSecurity_ACMEHTTP01BypassHardening(t *testing.T) {
	cases := []struct {
		name    string
		build   func() *http.Request
		want    bool
	}{
		{
			name: "legitimate RFC8555 GET",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/AbCdEf0123456789_-xyz", nil)
				r.RequestURI = "/.well-known/acme-challenge/AbCdEf0123456789_-xyz"
				return r
			},
			want: true,
		},
		{
			name: "query string smuggling blocked",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/validtoken?redirect=/admin", nil)
				r.RequestURI = "/.well-known/acme-challenge/validtoken?redirect=/admin"
				return r
			},
			want: false,
		},
		{
			name: "websocket upgrade smuggling blocked",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/validtoken", nil)
				r.RequestURI = "/.well-known/acme-challenge/validtoken"
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
				return r
			},
			want: false,
		},
		{
			name: "GET with request body blocked",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/validtoken", strings.NewReader("payload"))
				r.RequestURI = "/.well-known/acme-challenge/validtoken"
				return r
			},
			want: false,
		},
		{
			name: "double slash prefix blocked",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com//.well-known/acme-challenge/validtoken", nil)
				r.RequestURI = "//.well-known/acme-challenge/validtoken"
				return r
			},
			want: false,
		},
		{
			name: "percent encoded character blocked",
			build: func() *http.Request {
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/valid%61token", nil)
				r.RequestURI = "/.well-known/acme-challenge/valid%61token"
				return r
			},
			want: false,
		},
		{
			name: "oversized token (>256 chars) blocked",
			build: func() *http.Request {
				tok := strings.Repeat("a", 257)
				r := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/"+tok, nil)
				r.RequestURI = "/.well-known/acme-challenge/" + tok
				return r
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsACMEHTTPChallenge(tc.build()); got != tc.want {
				t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestSecurity_KeepAliveACMEPiggybackingBlocked(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	adminHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			adminHit = true
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"GB"}
	cfg.AllowPrivateIPs = false
	cfg.TrustProxyHeaders = true
	cfg.AllowLetsEncrypt = true
	cfg.BlockActionHTTP = config.BlockActionDrop
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPPort = uPort
	_, _ = cfgMgr.Update(cfg)

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile)
	st := stats.NewStore()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hp := NewHTTPProxy(80, cfgMgr, geoSvc, st)
	go func() { _ = hp.Serve(ln) }()
	defer hp.server.Close()

	// Single raw TCP keep-alive socket: send valid ACME challenge first, then attempt /admin on the same connection
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq1 := "GET /.well-known/acme-challenge/Token_123 HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 8.8.8.8\r\nConnection: keep-alive\r\n\r\n"
	if _, err := conn.Write([]byte(rawReq1)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp1, err := http.ReadResponse(br, nil)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("first ACME request expected 200, got resp=%v err=%v", resp1, err)
	}
	_, _ = io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()

	// Now piggyback /admin on the exact same TCP connection
	rawReq2 := "GET /admin HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-For: 8.8.8.8\r\nConnection: keep-alive\r\n\r\n"
	_, _ = conn.Write([]byte(rawReq2))

	// Expect silent drop (EOF / connection closed, zero response bytes)
	buf := make([]byte, 64)
	n, err := br.Read(buf)
	if n > 0 || err == nil {
		t.Fatalf("expected silent drop on piggybacked /admin request, got %d bytes (%q), err=%v", n, string(buf[:n]), err)
	}
	if adminHit {
		t.Fatal("SECURITY FAILURE: /admin reached upstream via keep-alive ACME piggybacking")
	}
}

func TestSecurity_TLSALPN01SmugglingAndDefaultOff(t *testing.T) {
	// 1. Default config must have AllowLetsEncryptTLS=false so Nginx/NPM users aren't exposed to ALPN spoofing
	if config.DefaultConfig().AllowLetsEncryptTLS {
		t.Fatal("SECURITY FAILURE: AllowLetsEncryptTLS must default to false")
	}

	// 2. Multi-ALPN smuggling: ["acme-tls/1", "http/1.1"] must NEVER set IsACMETLS=true
	multiALPN := captureClientHello(t, "secret.example.com", []string{"acme-tls/1", "http/1.1"})
	info := ParseTLSClientHello(multiALPN)
	if info.IsACMETLS {
		t.Fatalf("SECURITY FAILURE: multi-ALPN smuggling detected as IsACMETLS=true: %+v", info)
	}

	// 3. Single ALPN ["acme-tls/1"] WITHOUT SNI must NOT set IsACMETLS=true
	noSNI := captureClientHello(t, "", []string{"acme-tls/1"})
	infoNoSNI := ParseTLSClientHello(noSNI)
	if infoNoSNI.IsACMETLS {
		t.Fatalf("SECURITY FAILURE: acme-tls/1 without SNI detected as IsACMETLS=true: %+v", infoNoSNI)
	}

	// 4. End-to-end Port 443 test: blocked IP with ALPN ["acme-tls/1"] is BLOCKED when AllowLetsEncryptTLS=false (default)
	tlsUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsUpstream.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
	tlsUpstream.StartTLS()
	defer tlsUpstream.Close()

	u, _ := url.Parse(tlsUpstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.AllowPrivateIPs = false
	cfg.AllowUnknownCountry = false
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPSPort = uPort
	_, _ = cfgMgr.Update(cfg) // AllowLetsEncryptTLS remains false!

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), "")
	st := stats.NewStore()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tp := NewTCPProxy(443, cfgMgr, geoSvc, st)
	go func() { _ = tp.Serve(ln) }()
	defer tp.Close()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "secret.example.com",
		NextProtos:         []string{"acme-tls/1"},
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("SECURITY FAILURE: blocked IP bypassed port 443 using acme-tls/1 when AllowLetsEncryptTLS=false")
	}

	// 5. Even with AllowLetsEncryptTLS=true, multi-ALPN ["acme-tls/1", "http/1.1"] MUST be blocked!
	cfg.AllowLetsEncryptTLS = true
	_, _ = cfgMgr.Update(cfg)

	conn2, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "secret.example.com",
		NextProtos:         []string{"acme-tls/1", "http/1.1"},
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = conn2.Close()
		t.Fatal("SECURITY FAILURE: blocked IP bypassed port 443 using multi-ALPN smuggling")
	}
}

func TestSecurity_HeaderAndHostSpoofing(t *testing.T) {
	var seenXFF, seenXRI, seenProto, seenForwarded string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenXFF = r.Header.Get("X-Forwarded-For")
		seenXRI = r.Header.Get("X-Real-IP")
		seenProto = r.Header.Get("X-Forwarded-Proto")
		seenForwarded = r.Header.Get("Forwarded")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.AllowPrivateIPs = true
	cfg.TrustProxyHeaders = false // Direct exposure (default)
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPPort = uPort
	_, _ = cfgMgr.Update(cfg)

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), "")
	hp := NewHTTPProxy(80, cfgMgr, geoSvc, stats.NewStore())
	proxySrv := httptest.NewServer(hp)
	defer proxySrv.Close()

	// 1. Spoofed proxy headers must be sanitized/overwritten before upstream sees them
	req, _ := http.NewRequest("GET", proxySrv.URL+"/check", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=1.2.3.4;proto=https")
	resp, err := proxySrv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v / %v", resp, err)
	}
	_ = resp.Body.Close()
	if seenXFF != "127.0.0.1" || seenXRI != "127.0.0.1" || seenProto != "http" || seenForwarded != "" {
		t.Fatalf("SECURITY FAILURE: spoofed headers leaked to upstream: XFF=%q XRI=%q Proto=%q Forwarded=%q",
			seenXFF, seenXRI, seenProto, seenForwarded)
	}

	// 2. Malformed Host header & absolute-URI mismatch must return 400 Bad Request
	badHostReq := httptest.NewRequest("GET", "http://allowed.example.com/", nil)
	badHostReq.Host = "blocked.example.com"
	rec := httptest.NewRecorder()
	hp.ServeHTTP(rec, badHostReq)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("absolute-URI/Host mismatch expected 400, got %d", rec.Code)
	}

	slashHostReq := httptest.NewRequest("GET", "http://example.com/", nil)
	slashHostReq.Host = "evil.com/admin"
	rec2 := httptest.NewRecorder()
	hp.ServeHTTP(rec2, slashHostReq)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("slash in Host expected 400, got %d", rec2.Code)
	}
}

func buildCraftedClientHelloWithSNI(sni string) []byte {
	// Build minimal valid TLS ClientHello with arbitrary SNI bytes for negative security testing
	sniBytes := []byte(sni)
	var sniExt []byte
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniBytes)+3))
	sniExt = append(sniExt, 0x00) // host_name
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniBytes)))
	sniExt = append(sniExt, sniBytes...)

	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x0000) // SNI extension type
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExt)))
	exts = append(exts, sniExt...)

	var body []byte
	body = append(body, 0x03, 0x03)             // TLS 1.2
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01) // ClientHello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestSecurity_TLSClientHelloMalformedAndFuzz(t *testing.T) {
	// Malformed / truncated / garbage payloads must never panic
	malformed := [][]byte{
		nil,
		{},
		{0x16},
		{0x16, 0x03, 0x01, 0xFF, 0xFF},
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0xFF, 0xFF, 0xFF, 0x00},
		[]byte("GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"),
		make([]byte, 4096),
	}
	for i, raw := range malformed {
		info := ParseTLSClientHello(raw)
		if info.IsACMETLS || info.SNI != "" {
			t.Errorf("malformed payload #%d unexpectedly parsed: %+v", i, info)
		}
	}

	// Malicious SNI strings must be rejected (empty SNI)
	badSNIs := []string{
		"../../etc/passwd",
		"evil.com\r\nInjected: true",
		"evil.com\x00.good.com",
		"evil.com:443",
		"-bad.example.com",
		"a..b.example.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com",
		"evil.com/path",
	}
	for _, sni := range badSNIs {
		pkt := buildCraftedClientHelloWithSNI(sni)
		info := ParseTLSClientHello(pkt)
		if info.SNI != "" {
			t.Errorf("SECURITY FAILURE: malicious SNI %q accepted as %q", sni, info.SNI)
		}
	}

	// Valid SNI with uppercase and trailing dot is normalized cleanly
	okPkt := buildCraftedClientHelloWithSNI("App01.Example.COM.")
	if got := ParseTLSClientHello(okPkt).SNI; got != "app01.example.com" {
		t.Errorf("expected normalized SNI 'app01.example.com', got %q", got)
	}
}

func TestSecurity_IPBlocklistOverridesHostBypass(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AllowPrivateIPs = false
	cfg.BlockedIPs = []string{"203.0.113.99"}
	cfg.HostRules = []config.HostRule{
		{ID: "pub", Name: "Public", Hosts: []string{"public.example.com"}, Enabled: true, Mode: config.ModeBypass},
	}
	rules, err := config.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}

	dec := rules.EvaluateForHost(netip.MustParseAddr("203.0.113.99"), "GB", "public.example.com")
	if dec.Allowed || dec.Reason != "ip_blocklist" {
		t.Fatalf("SECURITY FAILURE: IP blocklist must override host bypass, got %+v", dec)
	}
}

func TestSecurity_ConcurrencyLimitListener(t *testing.T) {
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limLn := newLimitListener(baseLn, 2)
	defer limLn.Close()

	acceptedCh := make(chan net.Conn, 2)
	doneAccept := make(chan struct{})
	go func() {
		defer close(doneAccept)
		for i := 0; i < 2; i++ {
			c, err := limLn.Accept()
			if err == nil {
				acceptedCh <- c
			}
		}
		// Keep accepting so 3rd connection hits default branch & is closed immediately
		_, _ = limLn.Accept()
	}()

	c1, err := net.Dial("tcp", limLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.Dial("tcp", limLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Synchronize cleanly until both slots are occupied
	s1 := <-acceptedCh
	s2 := <-acceptedCh

	// 3rd simultaneous connection must be rejected/closed immediately
	c3, err := net.Dial("tcp", limLn.Addr().String())
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 1)
		_, rerr := c3.Read(b)
		_ = c3.Close()
		if rerr == nil {
			t.Fatal("expected 3rd connection beyond limit=2 to be closed")
		}
	}

	_ = s1.Close()
	_ = s2.Close()
	_ = limLn.Close()
	<-doneAccept
}

func TestSecurity_SlowlorisTCP443(t *testing.T) {
	// Verify stalled partial-TLS connections on Port 443 do not hang or block legitimate traffic
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("LEGIT-OK"))
	}))
	defer tlsUpstream.Close()
	u, _ := url.Parse(tlsUpstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.AllowPrivateIPs = true
	cfg.HostRules = []config.HostRule{
		{ID: "h1", Hosts: []string{"app.example.com"}, Enabled: true, Mode: config.ModeBypass},
	}
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPSPort = uPort
	_, _ = cfgMgr.Update(cfg)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tp := NewTCPProxy(443, cfgMgr, geoip.NewService(filepath.Join(dir, "geoip.mmdb"), ""), stats.NewStore())
	go func() { _ = tp.Serve(ln) }()
	defer tp.Close()

	// Open 15 slowloris clients that send a partial 5-byte TLS header claiming 4096 bytes and then stall
	var stalled []net.Conn
	for i := 0; i < 15; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x10, 0x00})
		stalled = append(stalled, c)
	}
	defer func() {
		for _, c := range stalled {
			_ = c.Close()
		}
	}()

	// Legitimate HTTPS client must still succeed immediately despite stalled connections
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "app.example.com", InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get("https://" + ln.Addr().String() + "/ok")
	if err != nil {
		t.Fatalf("legitimate TLS request failed during slowloris test: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "LEGIT-OK" {
		t.Fatalf("unexpected body: %q", string(body))
	}
}

func buildPaddedClientHello(sni string, padBytes int) []byte {
	sniBytes := []byte(sni)
	var sniExt []byte
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniBytes)+3))
	sniExt = append(sniExt, 0x00)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniBytes)))
	sniExt = append(sniExt, sniBytes...)

	var exts []byte
	if padBytes > 0 {
		// Place TLS padding extension (0x0015) BEFORE SNI to test padding-evasion resistance
		exts = binary.BigEndian.AppendUint16(exts, 0x0015)
		exts = binary.BigEndian.AppendUint16(exts, uint16(padBytes))
		exts = append(exts, make([]byte, padBytes)...)
	}
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExt)))
	exts = append(exts, sniExt...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// Split handshake into valid <=16384-byte TLS records
	var out []byte
	for off := 0; off < len(hs); {
		chunk := len(hs) - off
		if chunk > 16384 {
			chunk = 16384
		}
		out = append(out, 0x16, 0x03, 0x01)
		out = binary.BigEndian.AppendUint16(out, uint16(chunk))
		out = append(out, hs[off:off+chunk]...)
		off += chunk
	}
	return out
}

func splitIntoTwoTLSRecords(singleRecord []byte, splitAt int) []byte {
	hs := singleRecord[5:]
	if splitAt >= len(hs) {
		splitAt = len(hs) / 2
	}
	part1, part2 := hs[:splitAt], hs[splitAt:]
	var out []byte
	out = append(out, 0x16, 0x03, 0x01)
	out = binary.BigEndian.AppendUint16(out, uint16(len(part1)))
	out = append(out, part1...)
	out = append(out, 0x16, 0x03, 0x01)
	out = binary.BigEndian.AppendUint16(out, uint16(len(part2)))
	out = append(out, part2...)
	return out
}

type fakeRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeRemoteConn) RemoteAddr() net.Addr { return c.remote }

type fakeRemoteListener struct {
	net.Listener
	remote net.Addr
}

func (l *fakeRemoteListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &fakeRemoteConn{Conn: c, remote: l.remote}, nil
}

func TestSecurity_TLSFragmentationAndPaddingCannotBypassHostRule(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	var upstreamConns atomic.Int32
	// Wrap a TLS test server to verify zero unauthorized connections ever reach upstream
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamConns.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("UPSTREAM-REACHED"))
	}))
	defer tlsUpstream.Close()
	u, _ := url.Parse(tlsUpstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	// Real production scenario: Global allows DE, while host rule for secret.example.com strictly allows ONLY CH (blocks DE).
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"DE"}
	cfg.AllowPrivateIPs = false
	cfg.AllowUnknownCountry = false
	cfg.HostRules = []config.HostRule{
		{ID: "secret", Name: "Secret", Hosts: []string{"secret.example.com"}, Enabled: true, Mode: config.ModeAllowlist, Countries: []string{"CH"}},
	}
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPSPort = uPort
	if _, err := cfgMgr.Update(cfg); err != nil {
		t.Fatal(err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Present all incoming test connections as real German IP 193.99.144.80 (DE)
	ln := &fakeRemoteListener{
		Listener: rawLn,
		remote:   &net.TCPAddr{IP: net.ParseIP("193.99.144.80"), Port: 54321},
	}
	st := stats.NewStore()
	tp := NewTCPProxy(443, cfgMgr, geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile), st)
	go func() { _ = tp.Serve(ln) }()
	defer tp.Close()

	assertDropped := func(name string, send func(c net.Conn)) {
		t.Helper()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("%s: dial failed: %v", name, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		send(c)
		buf := make([]byte, 32)
		n, rerr := c.Read(buf)
		if n > 0 || rerr == nil {
			t.Fatalf("SECURITY FAILURE (%s): expected dropped connection, got %d bytes (err=%v)", name, n, rerr)
		}
	}

	// Attack 1: 1-byte + 2-byte TCP split of ClientHello for secret.example.com
	secretHello := captureClientHello(t, "secret.example.com", []string{"http/1.1"})
	assertDropped("1-byte TCP split", func(c net.Conn) {
		_, _ = c.Write(secretHello[:1])
		time.Sleep(15 * time.Millisecond)
		_, _ = c.Write(secretHello[1:3])
		time.Sleep(15 * time.Millisecond)
		_, _ = c.Write(secretHello[3:])
	})

	// Attack 2: Multi-record TLS Handshake fragmentation across 2 TLS records
	multiRec := splitIntoTwoTLSRecords(secretHello, 40)
	if parsed := ParseTLSClientHello(multiRec); parsed.SNI != "secret.example.com" || !parsed.Complete {
		t.Fatalf("ParseTLSClientHello failed to reassemble multi-record ClientHello: %+v", parsed)
	}
	assertDropped("multi-record TLS split", func(c net.Conn) {
		_, _ = c.Write(multiRec)
	})

	// Attack 3: 5000-byte TLS padding extension BEFORE SNI (previously >4096 bytes bypassed!)
	padded5k := buildPaddedClientHello("secret.example.com", 5000)
	assertDropped("5000-byte TLS padding before SNI", func(c net.Conn) {
		_, _ = c.Write(padded5k)
	})

	// Attack 4: 20,000-byte oversized padding exceeding maxPeekBytes (must fail closed!)
	padded20k := buildPaddedClientHello("secret.example.com", 20000)
	assertDropped("20000-byte oversized padding", func(c net.Conn) {
		_, _ = c.Write(padded20k)
	})

	// Attack 5: SNI-less TLS connection (ServerName: "") when a restrictive host rule is active
	noSNI := captureClientHello(t, "", []string{"http/1.1"})
	assertDropped("SNI-less TLS connection", func(c net.Conn) {
		_, _ = c.Write(noSNI)
	})

	if got := upstreamConns.Load(); got != 0 {
		t.Fatalf("SECURITY FAILURE: %d unauthorized connections reached upstream!", got)
	}

	// Sanity check: legitimate allowed host (public.example.com) succeeds cleanly!
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "public.example.com", InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get("https://" + ln.Addr().String() + "/ok")
	if err != nil {
		t.Fatalf("legitimate allowed host failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowed host, got %d", resp.StatusCode)
	}
}

func TestSecurity_XFFLeftmostSpoofingBlocked(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"DE"}
	cfg.AllowPrivateIPs = false
	cfg.TrustProxyHeaders = true
	cfg.BlockActionHTTP = config.BlockAction403
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPPort = uPort
	_, _ = cfgMgr.Update(cfg)

	hp := NewHTTPProxy(80, cfgMgr, geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile), stats.NewStore())
	proxySrv := httptest.NewServer(hp)
	defer proxySrv.Close()

	// Attacker spoofs German IP (193.99.144.80) on left, upstream proxy appends real US IP (8.8.8.8) on right
	req1, _ := http.NewRequest("GET", proxySrv.URL+"/secret", nil)
	req1.Header.Set("X-Forwarded-For", "193.99.144.80, 8.8.8.8")
	resp1, err := proxySrv.Client().Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: leftmost XFF spoofing allowed! status=%d", resp1.StatusCode)
	}

	// Multiple XFF headers with internal LB private IP appended at very end
	req2, _ := http.NewRequest("GET", proxySrv.URL+"/secret", nil)
	req2.Header.Add("X-Forwarded-For", "193.99.144.80")
	req2.Header.Add("X-Forwarded-For", "8.8.8.8, 10.0.0.5")
	resp2, err := proxySrv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: multi-header XFF spoofing allowed! status=%d", resp2.StatusCode)
	}

	// Legitimate German client behind internal LB (rightmost non-private is DE)
	req3, _ := http.NewRequest("GET", proxySrv.URL+"/ok", nil)
	req3.Header.Set("X-Forwarded-For", "8.8.8.8, 193.99.144.80, 10.0.0.5")
	resp3, err := proxySrv.Client().Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("legitimate DE client behind LB expected 200, got %d", resp3.StatusCode)
	}
}

func TestSecurity_ACMEHeaderSmugglingAndHTTPMethods(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	var seenHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	uPort, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"GB"}
	cfg.AllowPrivateIPs = false
	cfg.AllowUnknownCountry = false
	cfg.TrustProxyHeaders = false
	cfg.AllowLetsEncrypt = true
	cfg.BlockActionHTTP = config.BlockAction403
	cfg.UpstreamHost = u.Hostname()
	cfg.UpstreamHTTPPort = uPort
	_, _ = cfgMgr.Update(cfg)

	hp := NewHTTPProxy(80, cfgMgr, geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile), stats.NewStore())

	// 1. ACME bypass MUST strip X-Original-URL, X-Rewrite-URL, Cookie, Authorization, X-Forwarded-Host, CF-Connecting-IP
	acmeReq := httptest.NewRequest("GET", "http://example.com/.well-known/acme-challenge/ValidToken_123", nil)
	acmeReq.RequestURI = "/.well-known/acme-challenge/ValidToken_123"
	acmeReq.RemoteAddr = "8.8.8.8:54321"
	acmeReq.Header.Set("User-Agent", "Let's Encrypt validation server")
	acmeReq.Header.Set("X-Original-URL", "/admin/delete")
	acmeReq.Header.Set("X-Rewrite-URL", "/admin")
	acmeReq.Header.Set("Cookie", "session=hijack")
	acmeReq.Header.Set("Authorization", "Bearer leaked")
	acmeReq.Header.Set("X-Forwarded-Host", "evil.example")
	acmeReq.Header.Set("CF-Connecting-IP", "193.99.144.80")

	rec := httptest.NewRecorder()
	hp.ServeHTTP(rec, acmeReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid ACME bypass expected 200, got %d", rec.Code)
	}
	for _, forbidden := range []string{"X-Original-URL", "X-Rewrite-URL", "Cookie", "Authorization", "X-Forwarded-Host", "CF-Connecting-IP"} {
		if v := seenHeaders.Get(forbidden); v != "" {
			t.Fatalf("SECURITY FAILURE: header %s=%q leaked through ACME bypass!", forbidden, v)
		}
	}
	if seenHeaders.Get("User-Agent") != "Let's Encrypt validation server" {
		t.Errorf("expected User-Agent preserved on ACME bypass, got %q", seenHeaders.Get("User-Agent"))
	}

	// 2. CONNECT and TRACE methods rejected with 405
	for _, method := range []string{http.MethodConnect, http.MethodTrace} {
		r := httptest.NewRequest(method, "http://example.com/", nil)
		rr := httptest.NewRecorder()
		hp.ServeHTTP(rr, r)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("method %s expected 405, got %d", method, rr.Code)
		}
	}

	// 3. Malformed Host headers rejected with 400
	for _, badHost := range []string{"evil.com?x=1", "evil.com#frag", "evil.com..foo", "evil.com..", "evil.com;bar", "evil.com:99999", "evil.com\x00"} {
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		r.Host = badHost
		rr := httptest.NewRecorder()
		hp.ServeHTTP(rr, r)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("malformed Host %q expected 400, got %d", badHost, rr.Code)
		}
	}

	// 4. HTTP/1.0 empty Host blocked when restrictive host rule would block the client
	cfg.Mode = config.ModeBlocklist
	cfg.Countries = []string{}
	cfg.AllowUnknownCountry = true
	cfg.HostRules = []config.HostRule{
		{ID: "secret", Hosts: []string{"secret.example.com"}, Enabled: true, Mode: config.ModeAllowlist, Countries: []string{"CH"}},
	}
	_, _ = cfgMgr.Update(cfg)

	noHostReq := httptest.NewRequest("GET", "/", nil)
	noHostReq.Host = ""
	noHostReq.URL.Host = ""
	noHostReq.RemoteAddr = "8.8.8.8:12345"
	rrNoHost := httptest.NewRecorder()
	hp.ServeHTTP(rrNoHost, noHostReq)
	if rrNoHost.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: empty Host bypassed restrictive host rule! got %d", rrNoHost.Code)
	}
}

func TestSecurity_StatsLogTruncationAndSanitization(t *testing.T) {
	st := stats.NewStore()
	hugePath := "/admin/" + strings.Repeat("A", 60000) + "\r\nINJECTED\x00"
	st.Record(stats.LogEntry{
		Protocol:    "HTTP",
		Port:        80,
		ClientIP:    "8.8.8.8",
		CountryCode: "US",
		Host:        "example.com\r\nFake",
		Path:        hugePath,
		Action:      "blocked",
		Reason:      "country_blocked",
	})
	entries := st.Logs("all", 10)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if len(entries[0].Path) > 260 {
		t.Fatalf("SECURITY FAILURE: huge path was not truncated (len=%d)", len(entries[0].Path))
	}
	if strings.ContainsAny(entries[0].Host+entries[0].Path, "\r\n\x00") {
		t.Fatalf("SECURITY FAILURE: control characters not stripped from log entry: %+v", entries[0])
	}
}

func TestSecurity_AdditionalSecurityModulesEndToEnd(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	var upstreamHits atomic.Int32
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer httpUpstream.Close()
	hu, _ := url.Parse(httpUpstream.URL)
	hPort, _ := strconv.Atoi(hu.Port())

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TLS-OK"))
	}))
	defer tlsUpstream.Close()
	tu, _ := url.Parse(tlsUpstream.URL)
	tPort, _ := strconv.Atoi(tu.Port())

	dir := t.TempDir()
	// Pre-seed cached threat & Tor lists on disk for deterministic offline test
	if err := os.WriteFile(filepath.Join(dir, "threat-ips.txt"), []byte("193.99.144.81\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tor-exits.txt"), []byte("193.99.144.82\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgMgr, _ := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	cfg := cfgMgr.Get()
	cfg.Mode = config.ModeAllowlist
	cfg.Countries = []string{"DE"}
	cfg.AllowPrivateIPs = false
	cfg.AllowUnknownCountry = false
	cfg.BlockActionHTTP = config.BlockAction403
	cfg.BlockDirectIP = true
	cfg.BlockThreatIPs = true
	cfg.BlockTorExits = true
	cfg.AutoBanEnabled = true
	cfg.AutoBanScanners = true
	cfg.AutoBanErrors = true
	cfg.AutoBanBurst = true
	cfg.AutoBanErrorThreshold = 3
	cfg.AutoBanBurstThreshold = 50
	cfg.AutoBanWindowSec = 60
	cfg.AutoBanDurationMin = 30
	cfg.UpstreamHost = hu.Hostname()
	cfg.UpstreamHTTPPort = hPort
	cfg.UpstreamHTTPSPort = tPort
	if _, err := cfgMgr.Update(cfg); err != nil {
		t.Fatal(err)
	}

	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), dbFile)
	st := stats.NewStore()
	banner := security.NewAutoBanner()
	threats := security.NewThreatService(dir)

	hp := NewHTTPProxy(80, cfgMgr, geoSvc, st)
	hp.SetSecurity(banner, threats)

	// 1. Direct-IP Host header on Port 80 blocked even from allowed DE IP
	directReq := httptest.NewRequest("GET", "http://1.2.3.4/home", nil)
	directReq.Host = "1.2.3.4"
	directReq.RemoteAddr = "193.99.144.80:11111"
	rr := httptest.NewRecorder()
	hp.ServeHTTP(rr, directReq)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected direct-IP HTTP blocked (403), got %d", rr.Code)
	}

	// 2. Threat IP & Tor Exit IP blocked even when geolocating to allowed country DE
	threatReq := httptest.NewRequest("GET", "http://app.example.com/", nil)
	threatReq.RemoteAddr = "193.99.144.81:11111"
	rr2 := httptest.NewRecorder()
	hp.ServeHTTP(rr2, threatReq)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("expected threat IP blocked (403), got %d", rr2.Code)
	}

	torReq := httptest.NewRequest("GET", "http://app.example.com/", nil)
	torReq.RemoteAddr = "193.99.144.82:11111"
	rr3 := httptest.NewRecorder()
	hp.ServeHTTP(rr3, torReq)
	if rr3.Code != http.StatusForbidden {
		t.Fatalf("expected Tor exit IP blocked (403), got %d", rr3.Code)
	}

	// 3. Scanner probe on Port 80 blocks immediately (never hits upstream) & bans IP across Port 80 AND Port 443 on 2nd hit
	scannerIP := "193.99.144.80"
	hitsBefore := upstreamHits.Load()
	for _, probe := range []string{"/.env", "/console/@fs/proc/self/environ"} {
		r := httptest.NewRequest("GET", "http://app.example.com"+probe, nil)
		r.RequestURI = probe
		r.RemoteAddr = scannerIP + ":22222"
		rec := httptest.NewRecorder()
		hp.ServeHTTP(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected scanner probe %s blocked, got %d", probe, rec.Code)
		}
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatal("SECURITY FAILURE: HTTP scanner probe reached upstream!")
	}

	// Normal request on Port 80 from now-banned scannerIP is dropped/403
	normalReq := httptest.NewRequest("GET", "http://app.example.com/ok", nil)
	normalReq.RemoteAddr = scannerIP + ":22223"
	recBanned := httptest.NewRecorder()
	hp.ServeHTTP(recBanned, normalReq)
	if recBanned.Code != http.StatusForbidden {
		t.Fatalf("expected auto-banned IP blocked on normal HTTP path, got %d", recBanned.Code)
	}

	// Same auto-banned IP is ALSO blocked on Port 443!
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &fakeRemoteListener{
		Listener: rawLn,
		remote:   &net.TCPAddr{IP: net.ParseIP(scannerIP), Port: 33333},
	}
	tp := NewTCPProxy(443, cfgMgr, geoSvc, st)
	tp.SetSecurity(banner, threats)
	go func() { _ = tp.Serve(ln) }()
	defer tp.Close()

	tlsClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "app.example.com", InsecureSkipVerify: true},
		},
	}
	if _, err := tlsClient.Get("https://" + ln.Addr().String() + "/"); err == nil {
		t.Fatal("SECURITY FAILURE: auto-banned IP was allowed through Port 443!")
	}

	// After unbanning scannerIP, Direct-IP TLS (no SNI) is STILL blocked on Port 443, while valid domain SNI succeeds!
	banner.Unban(scannerIP)
	noSNIClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "", InsecureSkipVerify: true},
		},
	}
	if _, err := noSNIClient.Get("https://" + ln.Addr().String() + "/"); err == nil {
		t.Fatal("SECURITY FAILURE: Direct-IP (no SNI) TLS connection bypassed BlockDirectIP on Port 443!")
	}

	respOK, err := tlsClient.Get("https://" + ln.Addr().String() + "/ok")
	if err != nil || respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected unbanned DE client with valid SNI to succeed on Port 443, got resp=%v err=%v", respOK, err)
	}
	_ = respOK.Body.Close()

	// 4. Repeated 404 errors on Port 80 trigger Auto-Ban at threshold=3
	errIP := "193.99.144.85"
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", "http://app.example.com/missing", nil)
		r.RemoteAddr = errIP + ":44444"
		rec := httptest.NewRecorder()
		hp.ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("404 probe #%d expected 404 from upstream, got %d", i+1, rec.Code)
		}
	}
	rAfter := httptest.NewRequest("GET", "http://app.example.com/ok", nil)
	rAfter.RemoteAddr = errIP + ":44445"
	recAfter := httptest.NewRecorder()
	hp.ServeHTTP(recAfter, rAfter)
	if recAfter.Code != http.StatusForbidden {
		t.Fatalf("expected IP to be auto-banned after 3x 404 errors, got %d", recAfter.Code)
	}
}
