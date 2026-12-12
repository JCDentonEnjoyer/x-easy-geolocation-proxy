package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/stats"
)

func TestSecurity_UICSRFHeadersAndBruteForceRateLimit(t *testing.T) {
	dir := t.TempDir()
	cfgMgr, err := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), "")
	st := stats.NewStore()

	// 1. Even with empty ADMIN_PASSWORD (LAN open mode), cross-origin CSRF must be blocked!
	openSrv := NewServer(8181, "", cfgMgr, geoSvc, st)
	openTS := httptest.NewServer(openSrv.Handler())
	defer openTS.Close()

	csrfReq, _ := http.NewRequest("PUT", openTS.URL+"/api/config", bytes.NewBufferString(`{"enabled":false}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("Origin", "https://evil-attacker.example")
	resp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: cross-origin PUT /api/config expected 403, got %d", resp.StatusCode)
	}

	// Verify hardening headers are present
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers: %+v", resp.Header)
	}

	// Cross-site Sec-Fetch-Site without Origin must be blocked
	sfsReq, _ := http.NewRequest("POST", openTS.URL+"/api/stats/reset", nil)
	sfsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsResp, err := http.DefaultClient.Do(sfsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = sfsResp.Body.Close()
	if sfsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: Sec-Fetch-Site cross-site expected 403, got %d", sfsResp.StatusCode)
	}

	// Cross-origin Referer without Origin must be blocked
	refReq, _ := http.NewRequest("POST", openTS.URL+"/api/stats/reset", nil)
	refReq.Header.Set("Referer", "https://evil.example/csrf.html")
	refResp, err := http.DefaultClient.Do(refReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = refResp.Body.Close()
	if refResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: cross-origin Referer expected 403, got %d", refResp.StatusCode)
	}

	// Invalid port in /api/test-upstream must return 400
	portReq, _ := http.NewRequest("POST", openTS.URL+"/api/test-upstream", strings.NewReader(`{"host":"127.0.0.1","http_port":99999,"https_port":443}`))
	portReq.Header.Set("Content-Type", "application/json")
	portResp, err := http.DefaultClient.Do(portReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = portResp.Body.Close()
	if portResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid upstream port expected 400, got %d", portResp.StatusCode)
	}

	// Oversized JSON payload (>1 MB) must be rejected
	huge := `{"upstream_host":"` + strings.Repeat("a", 1200000) + `"}`
	bigReq, _ := http.NewRequest("PUT", openTS.URL+"/api/config", strings.NewReader(huge))
	bigReq.Header.Set("Content-Type", "application/json")
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized JSON expected 400, got %d", bigResp.StatusCode)
	}

	// 2. Login brute-force rate limit (after 10 failures -> 429)
	authSrv := NewServer(8181, "correct-horse-battery-staple", cfgMgr, geoSvc, st)
	authTS := httptest.NewServer(authSrv.Handler())
	defer authTS.Close()

	for i := 0; i < 10; i++ {
		r, err := http.Post(authTS.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"wrong"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.StatusCode)
		}
	}

	r11, err := http.Post(authTS.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"correct-horse-battery-staple"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = r11.Body.Close()
	if r11.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("SECURITY FAILURE: 11th login attempt expected 429 rate limit, got %d", r11.StatusCode)
	}

	// 3. Default password warning must NEVER leak to unauthenticated callers, only after sign-in
	defSrv := NewServer(8181, "changeme", cfgMgr, geoSvc, st)
	defTS := httptest.NewServer(defSrv.Handler())
	defer defTS.Close()

	stResp, err := http.Get(defTS.URL + "/api/auth/status")
	if err != nil {
		t.Fatal(err)
	}
	var stBody map[string]bool
	_ = json.NewDecoder(stResp.Body).Decode(&stBody)
	_ = stResp.Body.Close()
	if stBody["default_password"] {
		t.Fatal("SECURITY FAILURE: default_password leaked to unauthenticated caller!")
	}

	loginResp, err := http.Post(defTS.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"changeme"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("default password login failed: %v / %v", loginResp, err)
	}
	var loginBody map[string]bool
	_ = json.NewDecoder(loginResp.Body).Decode(&loginBody)
	_ = loginResp.Body.Close()
	if !loginBody["default_password"] {
		t.Fatal("expected default_password=true after signing in with 'changeme'")
	}
}
