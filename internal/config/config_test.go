package config

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestCompileAndEvaluate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Mode = ModeAllowlist
	cfg.Countries = []string{"de", "AT", "de"}
	cfg.AllowedIPs = []string{"203.0.113.5", "198.51.100.0/24"}
	cfg.BlockedIPs = []string{"193.99.144.80"}
	cfg.AllowPrivateIPs = true
	cfg.AllowUnknownCountry = false

	rules, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if len(rules.Config.Countries) != 2 || rules.Config.Countries[0] != "AT" || rules.Config.Countries[1] != "DE" {
		t.Fatalf("unexpected normalized countries: %v", rules.Config.Countries)
	}

	cases := []struct {
		name    string
		ip      string
		country string
		allowed bool
		reason  string
	}{
		{"private IPv4", "192.168.1.50", "", true, "private_ip"},
		{"private IPv4-mapped IPv6", "::ffff:10.0.0.1", "", true, "private_ip"},
		{"tailscale CGNAT", "100.64.10.20", "", true, "private_ip"},
		{"IP allowlist overrides country", "203.0.113.5", "US", true, "ip_allowlist"},
		{"CIDR allowlist overrides country", "198.51.100.42", "CN", true, "ip_allowlist"},
		{"IP blocklist overrides allowed country", "193.99.144.80", "DE", false, "ip_blocklist"},
		{"allowed country DE", "91.65.1.1", "DE", true, "country_allowed"},
		{"blocked country US", "8.8.8.8", "US", false, "country_blocked"},
		{"unknown country blocked", "1.2.3.4", "", false, "unknown_blocked"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := rules.Evaluate(netip.MustParseAddr(tc.ip), tc.country)
			if dec.Allowed != tc.allowed || dec.Reason != tc.reason {
				t.Errorf("Evaluate(%s, %s) = %+v, want allowed=%v reason=%s", tc.ip, tc.country, dec, tc.allowed, tc.reason)
			}
		})
	}

	// Blocklist mode check
	cfg.Mode = ModeBlocklist
	cfg.Countries = []string{"RU", "CN"}
	cfg.AllowUnknownCountry = true
	rules, err = Compile(cfg)
	if err != nil {
		t.Fatalf("Compile blocklist failed: %v", err)
	}
	if dec := rules.Evaluate(netip.MustParseAddr("8.8.8.8"), "US"); !dec.Allowed {
		t.Errorf("expected US allowed in blocklist mode, got %+v", dec)
	}
	if dec := rules.Evaluate(netip.MustParseAddr("5.5.5.5"), "RU"); dec.Allowed {
		t.Errorf("expected RU blocked in blocklist mode, got %+v", dec)
	}
	if dec := rules.Evaluate(netip.MustParseAddr("1.2.3.4"), ""); !dec.Allowed || dec.Reason != "unknown_allowed" {
		t.Errorf("expected unknown allowed, got %+v", dec)
	}

	// Disabled master toggle allows everything
	cfg.Enabled = false
	rules, _ = Compile(cfg)
	if dec := rules.Evaluate(netip.MustParseAddr("5.5.5.5"), "RU"); !dec.Allowed || dec.Reason != "disabled" {
		t.Errorf("expected disabled bypass, got %+v", dec)
	}
}

func TestValidationErrors(t *testing.T) {
	base := DefaultConfig()

	badMode := base
	badMode.Mode = "invalid"
	if _, err := Compile(badMode); err == nil {
		t.Error("expected error for invalid mode")
	}

	badCountry := base
	badCountry.Countries = []string{"GER"}
	if _, err := Compile(badCountry); err == nil {
		t.Error("expected error for 3-letter country code")
	}

	badCIDR := base
	badCIDR.AllowedIPs = []string{"not-an-ip"}
	if _, err := Compile(badCIDR); err == nil {
		t.Error("expected error for invalid IP")
	}

	badHost := base
	badHost.UpstreamHost = "http://npm"
	if _, err := Compile(badHost); err == nil {
		t.Error("expected error for upstream_host containing scheme/slash")
	}
}

func TestDefaultsAndHostRules(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.BlockActionHTTP != BlockActionDrop {
		t.Errorf("expected default BlockActionHTTP=drop, got %q", cfg.BlockActionHTTP)
	}
	if len(cfg.Countries) != 1 || cfg.Countries[0] != "GB" {
		t.Errorf("expected default countries=[GB], got %v", cfg.Countries)
	}
	if cfg.UpstreamHost != "host.docker.internal" || cfg.UpstreamHTTPPort != 8080 || cfg.UpstreamHTTPSPort != 8443 {
		t.Errorf("unexpected default upstream: %s:%d/%d", cfg.UpstreamHost, cfg.UpstreamHTTPPort, cfg.UpstreamHTTPSPort)
	}

	cfg.AllowPrivateIPs = false
	cfg.Mode = ModeAllowlist
	cfg.Countries = []string{"GB"}
	cfg.HostRules = []HostRule{
		{ID: "r1", Name: "EU Apps", Hosts: []string{"app01.example.com, app02.example.com"}, Enabled: true, Mode: ModeAllowlist, Countries: []string{"DE", "US"}},
		{ID: "r2", Host: "*.public.example.com", Enabled: true, Mode: ModeBypass},
		{ID: "r3", Host: "paused.example.com", Enabled: false, Mode: ModeBypass},
	}

	rules, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile host rules failed: %v", err)
	}
	if !rules.HasActiveHostRules() {
		t.Fatal("expected HasActiveHostRules=true")
	}

	usIP := netip.MustParseAddr("8.8.8.8")
	gbIP := netip.MustParseAddr("81.2.69.142")

	// Global rule blocks US on unmatched host
	if dec := rules.EvaluateForHost(usIP, "US", "other.example.com"); dec.Allowed || dec.Reason != "country_blocked" {
		t.Errorf("unmatched host US expected global block, got %+v", dec)
	}
	// Exact host rule allows US on app01.example.com (even with :80 port suffix) & app02.example.com
	if dec := rules.EvaluateForHost(usIP, "US", "app01.example.com:80"); !dec.Allowed || dec.Reason != "host_rule_allowed" || dec.MatchedHost != "EU Apps (app01.example.com)" {
		t.Errorf("app01.example.com US expected host_rule_allowed, got %+v", dec)
	}
	if dec := rules.EvaluateForHost(usIP, "US", "app02.example.com"); !dec.Allowed || dec.Reason != "host_rule_allowed" || dec.MatchedHost != "EU Apps (app02.example.com)" {
		t.Errorf("app02.example.com US expected host_rule_allowed, got %+v", dec)
	}
	// Exact host rule blocks GB on app01.example.com (only DE, US allowed there)
	if dec := rules.EvaluateForHost(gbIP, "GB", "app01.example.com"); dec.Allowed || dec.Reason != "host_rule_blocked" {
		t.Errorf("app01.example.com GB expected host_rule_blocked, got %+v", dec)
	}
	// Wildcard bypass allows any country on foo.public.example.com
	if dec := rules.EvaluateForHost(usIP, "US", "foo.public.example.com"); !dec.Allowed || dec.Reason != "host_rule_bypass" || dec.MatchedHost != "*.public.example.com" {
		t.Errorf("wildcard bypass expected host_rule_bypass, got %+v", dec)
	}
	// Disabled host rule falls back to global rule (blocks US)
	if dec := rules.EvaluateForHost(usIP, "US", "paused.example.com"); dec.Allowed || dec.Reason != "country_blocked" {
		t.Errorf("paused host rule should fall back to global, got %+v", dec)
	}

	// Duplicate host must fail validation
	cfg.HostRules = append(cfg.HostRules, HostRule{Host: "APP01.EXAMPLE.COM", Enabled: true, Mode: ModeBypass})
	if _, err := Compile(cfg); err == nil {
		t.Error("expected error for duplicate host rule")
	}
}

func TestPersistenceRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	mgr, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("LoadOrCreate failed: %v", err)
	}

	cfg := mgr.Get()
	cfg.Countries = []string{"DE", "AT", "CH"}
	cfg.UpstreamHost = "10.0.0.5"
	cfg.UpstreamHTTPPort = 8080
	if _, err := mgr.Update(cfg); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	mgr2, err := LoadOrCreate(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	got := mgr2.Get()
	if got.UpstreamHost != "10.0.0.5" || got.UpstreamHTTPPort != 8080 || len(got.Countries) != 3 {
		t.Fatalf("reloaded config mismatch: %+v", got)
	}
}
