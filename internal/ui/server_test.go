package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/stats"
)

func TestUIAuthAndConfigAPI(t *testing.T) {
	dir := t.TempDir()
	cfgMgr, err := config.LoadOrCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	geoSvc := geoip.NewService(filepath.Join(dir, "geoip.mmdb"), "")
	st := stats.NewStore()

	srv := NewServer(8181, "super-secret", cfgMgr, geoSvc, st)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Health endpoint must be accessible without auth
	res, err := http.Get(ts.URL + "/api/health")
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("health expected 200, got %v / %v", res, err)
	}
	_ = res.Body.Close()

	// Config endpoint must reject unauthenticated requests
	res, err = http.Get(ts.URL + "/api/config")
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/config expected 401, got %d", res.StatusCode)
	}
	_ = res.Body.Close()

	// Wrong password fails
	res, _ = http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"wrong"}`))
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password expected 401, got %d", res.StatusCode)
	}
	_ = res.Body.Close()

	// Correct password returns session cookie
	res, err = http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"password":"super-secret"}`))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("valid login expected 200, got %d / %v", res.StatusCode, err)
	}
	cookies := res.Cookies()
	_ = res.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	// Authenticated GET /api/config succeeds
	req, _ := http.NewRequest("GET", ts.URL+"/api/config", nil)
	req.AddCookie(cookies[0])
	res, err = http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/config failed: %d / %v", res.StatusCode, err)
	}
	var cfg config.Config
	if err := json.NewDecoder(res.Body).Decode(&cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	_ = res.Body.Close()

	// Authenticated PUT /api/config updates rules
	cfg.Countries = []string{"DE", "AT"}
	payload, _ := json.Marshal(cfg)
	reqPut, _ := http.NewRequest("PUT", ts.URL+"/api/config", bytes.NewReader(payload))
	reqPut.Header.Set("Content-Type", "application/json")
	reqPut.AddCookie(cookies[0])
	res, err = http.DefaultClient.Do(reqPut)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/config failed: %d / %v", res.StatusCode, err)
	}
	_ = res.Body.Close()

	if got := cfgMgr.Get().Countries; len(got) != 2 || got[0] != "AT" || got[1] != "DE" {
		t.Fatalf("updated countries mismatch: %v", got)
	}

	// Test IP endpoint with ACME path simulation
	reqTest, _ := http.NewRequest("POST", ts.URL+"/api/test-ip",
		bytes.NewBufferString(`{"ip":"8.8.8.8","path":"/.well-known/acme-challenge/abc123"}`))
	reqTest.Header.Set("Content-Type", "application/json")
	reqTest.AddCookie(cookies[0])
	res, err = http.DefaultClient.Do(reqTest)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/test-ip failed: %d / %v", res.StatusCode, err)
	}
	var testOut map[string]any
	_ = json.NewDecoder(res.Body).Decode(&testOut)
	_ = res.Body.Close()
	if testOut["acme_bypass"] != true || testOut["allowed"] != true {
		t.Fatalf("expected acme_bypass=true & allowed=true, got %+v", testOut)
	}
}
