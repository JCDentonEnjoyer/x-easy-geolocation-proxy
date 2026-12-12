package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAutoBanner_ScannerErrorBurstExpiryAndUnban(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ab := NewAutoBanner()
	ab.nowFn = func() time.Time { return now }

	cfg := AutoBanSettings{
		Enabled:        true,
		Scanners:       true,
		Errors:         true,
		Burst:          true,
		ErrorThreshold: 3,
		BurstThreshold: 5,
		WindowSec:      60,
		DurationMin:    30,
	}

	// 1. Scanner trap bans on 2nd hit
	ip1 := netip.MustParseAddr("198.51.100.10")
	if ab.RecordScannerHit(ip1, "DE", cfg) {
		t.Fatal("expected first scanner hit not to trigger full ban yet")
	}
	if !ab.RecordScannerHit(ip1, "DE", cfg) {
		t.Fatal("expected second scanner hit to trigger temporary ban")
	}
	if banned, reason := ab.IsBanned(ip1); !banned || reason != "auto_ban_scanner" {
		t.Fatalf("expected ip1 banned (auto_ban_scanner), got banned=%v reason=%q", banned, reason)
	}

	// 2. HTTP error spikes ban on 3rd hit
	ip2 := netip.MustParseAddr("198.51.100.20")
	if ab.RecordHTTPError(ip2, "US", cfg) || ab.RecordHTTPError(ip2, "US", cfg) {
		t.Fatal("expected error ban only at threshold=3")
	}
	if !ab.RecordHTTPError(ip2, "US", cfg) {
		t.Fatal("expected 3rd error hit to trigger ban")
	}

	// 3. Connection burst bans on 5th connection
	ip3 := netip.MustParseAddr("198.51.100.30")
	for i := 0; i < 4; i++ {
		if ab.RecordConnection(ip3, "GB", cfg) {
			t.Fatalf("burst hit %d should not ban yet", i+1)
		}
	}
	if !ab.RecordConnection(ip3, "GB", cfg) {
		t.Fatal("expected 5th connection to trigger burst ban")
	}

	if got := len(ab.ActiveBans()); got != 3 {
		t.Fatalf("expected 3 active bans, got %d", got)
	}

	// 4. Manual unban removes ip1 immediately
	if !ab.Unban(ip1.String()) {
		t.Fatal("expected Unban to return true for banned ip1")
	}
	if banned, _ := ab.IsBanned(ip1); banned {
		t.Fatal("expected ip1 to be unbanned")
	}

	// 5. Expiry automatically clears bans after DurationMin
	now = now.Add(31 * time.Minute)
	if banned, _ := ab.IsBanned(ip2); banned {
		t.Fatal("expected ip2 ban to have expired after 31m")
	}
	if got := len(ab.ActiveBans()); got != 0 {
		t.Fatalf("expected 0 active bans after expiry, got %d", got)
	}
}

func TestIsHTTPScannerProbe(t *testing.T) {
	mustMatch := []string{
		"/.env",
		"/.env.local",
		"/.git/config",
		"/.htaccess",
		"/wp-login.php",
		"/wp-admin/setup-config.php",
		"/phpmyadmin/",
		"/app/@fs/proc/self/environ",
		"/console/@fs/proc/self/environ",
		"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
		"/actuator/env",
		"/cgi-bin/luci",
	}
	for _, p := range mustMatch {
		if !IsHTTPScannerProbe(p, p) {
			t.Errorf("expected %q to be detected as scanner probe", p)
		}
	}

	mustNotMatch := []string{
		"/",
		"/index.html",
		"/login",
		"/api/health",
		"/.well-known/acme-challenge/AbCdEf_123-xyz",
		"/assets/logo.svg",
		"/dashboard/settings",
	}
	for _, p := range mustNotMatch {
		if IsHTTPScannerProbe(p, p) {
			t.Errorf("did NOT expect legitimate path %q to trigger scanner probe", p)
		}
	}
}

func TestParseIPOrCIDRList_StripsPrivateAndBroadPrefixes(t *testing.T) {
	sample := `
# FireHOL / Spamhaus / IPsum mixed sample
0.0.0.0/0
0.0.0.0/8
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
192.168.1.50
127.0.0.1
100.64.0.0/10
169.254.169.254
::1/128
fc00::/7
fe80::/10
1.0.0.0/4
# Valid public threat entries:
203.0.113.0/24 ; SBL12345
198.51.100.42	7
198.51.100.99/32
2001:db8:dead::/48 ; SBL999
`
	ips, cidrs := ParseIPOrCIDRList([]byte(sample))

	// Private / loopback / overly broad prefixes must NEVER enter the blocklist
	for _, safe := range []string{"10.0.0.1", "172.16.5.5", "192.168.1.50", "127.0.0.1", "100.64.1.1", "169.254.169.254", "::1"} {
		addr := netip.MustParseAddr(safe)
		if _, ok := ips[addr]; ok {
			t.Fatalf("SECURITY/SAFETY FAILURE: private IP %s entered threat IP set", safe)
		}
		for _, c := range cidrs {
			if c.Contains(addr) {
				t.Fatalf("SECURITY/SAFETY FAILURE: private IP %s matched threat CIDR %s", safe, c)
			}
		}
	}

	// Valid public threat IPs & CIDRs must be present
	if _, ok := ips[netip.MustParseAddr("198.51.100.42")]; !ok {
		t.Fatal("expected IPsum entry 198.51.100.42 in parsed IP set")
	}
	if _, ok := ips[netip.MustParseAddr("198.51.100.99")]; !ok {
		t.Fatal("expected /32 entry 198.51.100.99 in parsed IP set")
	}
	if len(cidrs) != 2 {
		t.Fatalf("expected 2 valid public CIDRs (203.0.113.0/24 and 2001:db8:dead::/48), got %v", cidrs)
	}
}

func TestThreatService_FallbackCacheAndSSRFProtection(t *testing.T) {
	dir := t.TempDir()

	// 1. Default ThreatService must block loopback & cloud metadata downloads (SSRF protection)
	strictSvc := NewThreatService(dir)
	strictSvc.threatFeeds = []feedSpec{
		{name: "SSRF test", urls: []string{"http://127.0.0.1:8181/api/config", "http://169.254.169.254/latest/meta-data/"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := strictSvc.Update(ctx, true, false)
	if err == nil || !strings.Contains(err.Error(), "restricted address") {
		t.Fatalf("SECURITY FAILURE: expected restricted-address SSRF block, got err=%v", err)
	}

	// 2. Fallback behavior + cache persistence using local mock servers with unrestricted test client
	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingSrv.Close()

	fallbackThreatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.0/24 ; SBL1\n198.51.100.77\t5\n"))
	}))
	defer fallbackThreatSrv.Close()

	fallbackTorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# Tor exits\n198.51.100.200\n"))
	}))
	defer fallbackTorSrv.Close()

	svc := NewThreatService(dir)
	svc.httpClient = fallbackThreatSrv.Client()
	svc.threatFeeds = []feedSpec{
		{name: "Primary Down", urls: []string{failingSrv.URL}},
		{name: "Fallback Feed", urls: []string{fallbackThreatSrv.URL}},
	}
	svc.torFeeds = []feedSpec{
		{name: "Tor Primary Down", urls: []string{failingSrv.URL}},
		{name: "Tor Fallback", urls: []string{fallbackTorSrv.URL}},
	}

	info, err := svc.Update(ctx, true, true)
	if err != nil {
		t.Fatalf("expected fallback update to succeed, got err=%v", err)
	}
	if !info.ThreatLoaded || info.ThreatSource != "Fallback Feed" || info.ThreatIPCount != 1 || info.ThreatCIDRCount != 1 {
		t.Fatalf("unexpected threat info after fallback: %+v", info)
	}
	if !info.TorLoaded || info.TorSource != "Tor Fallback" || info.TorIPCount != 1 {
		t.Fatalf("unexpected tor info after fallback: %+v", info)
	}
	if !svc.IsThreatIP(netip.MustParseAddr("203.0.113.55")) || !svc.IsThreatIP(netip.MustParseAddr("198.51.100.77")) {
		t.Fatal("expected parsed threat IP & CIDR to match")
	}
	if !svc.IsTorExit(netip.MustParseAddr("198.51.100.200")) {
		t.Fatal("expected parsed Tor exit IP to match")
	}

	// 3. Reloading a brand-new ThreatService from dataDir loads cached lists offline immediately
	reloaded := NewThreatService(dir)
	if !reloaded.IsThreatIP(netip.MustParseAddr("203.0.113.55")) || !reloaded.IsTorExit(netip.MustParseAddr("198.51.100.200")) {
		t.Fatal("expected cached threat & Tor lists to reload cleanly from disk")
	}
}
