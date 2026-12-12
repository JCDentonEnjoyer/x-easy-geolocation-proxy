package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	ModeAllowlist = "allowlist"
	ModeBlocklist = "blocklist"
	ModeBypass    = "bypass" // Host-rule only: allow all countries for this host

	BlockAction403  = "403"
	BlockActionDrop = "drop"

	ProxyProtoOff = "off"
	ProxyProtoV1  = "v1"
	ProxyProtoV2  = "v2"
)

// HostRule defines a host-specific Geo-blocking override for one or more hosts/wildcards.
type HostRule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`  // Optional friendly label, e.g. "Internal Apps"
	Host      string   `json:"host,omitempty"`  // Legacy single/comma-separated host field (auto-migrated into Hosts)
	Hosts     []string `json:"hosts"`           // One or more hostnames or wildcards (e.g. "app01.example.com", "*.example.com")
	Enabled   bool     `json:"enabled"`
	Mode      string   `json:"mode"`            // "allowlist", "blocklist", or "bypass"
	Countries []string `json:"countries"`       // ISO-3166-1 alpha-2 codes
}

// Config holds all persistent settings editable via the Web UI.
type Config struct {
	Enabled             bool       `json:"enabled"`
	Mode                string     `json:"mode"` // "allowlist" or "blocklist"
	Countries           []string   `json:"countries"`
	HostRules           []HostRule `json:"host_rules"`
	AllowLetsEncrypt    bool       `json:"allow_letsencrypt"`
	AllowLetsEncryptTLS bool       `json:"allow_letsencrypt_tls"`
	AllowPrivateIPs     bool       `json:"allow_private_ips"`
	AllowUnknownCountry bool       `json:"allow_unknown_country"`
	AllowedIPs          []string   `json:"allowed_ips"`
	BlockedIPs          []string   `json:"blocked_ips"`
	UpstreamHost        string     `json:"upstream_host"`
	UpstreamHTTPPort    int        `json:"upstream_http_port"`
	UpstreamHTTPSPort   int        `json:"upstream_https_port"`
	BlockActionHTTP     string     `json:"block_action_http"`    // "drop" (default) or "403"
	ProxyProtocolHTTPS  string     `json:"proxy_protocol_https"` // "off", "v1", "v2"
	TrustProxyHeaders   bool       `json:"trust_proxy_headers"`
	GeoIPAutoUpdate     bool       `json:"geoip_auto_update"`
	GeoIPCustomURL      string     `json:"geoip_custom_url"`

	// Additional Security (opt-in modules configurable in the "Additional security" tab)
	BlockDirectIP         bool `json:"block_direct_ip"`
	BlockThreatIPs        bool `json:"block_threat_ips"`
	BlockTorExits         bool `json:"block_tor_exits"`
	ThreatAutoUpdate      bool `json:"threat_auto_update"`
	AutoBanEnabled        bool `json:"auto_ban_enabled"`
	AutoBanScanners       bool `json:"auto_ban_scanners"`
	AutoBanErrors         bool `json:"auto_ban_errors"`
	AutoBanBurst          bool `json:"auto_ban_burst"`
	AutoBanErrorThreshold int  `json:"auto_ban_error_threshold"`
	AutoBanBurstThreshold int  `json:"auto_ban_burst_threshold"`
	AutoBanWindowSec      int  `json:"auto_ban_window_sec"`
	AutoBanDurationMin    int  `json:"auto_ban_duration_min"`
}

// CompiledHostRule is an immutable, compiled host-specific rule entry.
type CompiledHostRule struct {
	Rule       HostRule
	Pattern    string // The specific matched host or wildcard pattern
	IsWildcard bool
	Suffix     string // for wildcard "*.example.com" -> ".example.com"
	CountrySet map[string]struct{}
}

// CompiledRules is an immutable, lock-free snapshot used on the hot request path.
type CompiledRules struct {
	Config            Config
	CountrySet        map[string]struct{}
	AllowedCIDRs      []netip.Prefix
	BlockedCIDRs      []netip.Prefix
	ExactHostRules    map[string]*CompiledHostRule
	WildcardHostRules []*CompiledHostRule
}

// HasActiveHostRules returns true if at least one host-specific rule is enabled.
func (r *CompiledRules) HasActiveHostRules() bool {
	return len(r.ExactHostRules) > 0 || len(r.WildcardHostRules) > 0
}

// Decision represents the outcome of evaluating a client IP (and optional host) against rules.
type Decision struct {
	Allowed     bool
	Reason      string
	MatchedHost string // Non-empty when a host-specific rule matched
}

// Manager safely manages reading, updating, and persisting configuration.
type Manager struct {
	path     string
	mu       sync.Mutex
	compiled atomic.Pointer[CompiledRules]
}

var privatePrefixes []netip.Prefix

func init() {
	cidrs := []string{
		"10.0.0.0/8",     // RFC1918
		"172.16.0.0/12",  // RFC1918
		"192.168.0.0/16", // RFC1918
		"127.0.0.0/8",    // IPv4 loopback
		"169.254.0.0/16", // IPv4 link-local
		"100.64.0.0/10",  // CGNAT / Tailscale
		"::1/128",        // IPv6 loopback
		"fc00::/7",       // IPv6 ULA
		"fe80::/10",      // IPv6 link-local
	}
	for _, c := range cidrs {
		privatePrefixes = append(privatePrefixes, netip.MustParsePrefix(c))
	}
}

// IsPrivateIP returns true for loopback, RFC1918, ULA, link-local, and CGNAT addresses.
func IsPrivateIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// DefaultConfig creates a sensible out-of-the-box config seeded from environment variables.
func DefaultConfig() Config {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("DEFAULT_MODE")))
	if mode != ModeAllowlist && mode != ModeBlocklist {
		mode = ModeAllowlist
	}

	countriesEnv := strings.TrimSpace(os.Getenv("DEFAULT_COUNTRIES"))
	var countries []string
	if countriesEnv == "" {
		if mode == ModeAllowlist {
			countries = []string{"GB"}
		} else {
			countries = []string{}
		}
	} else {
		for _, part := range strings.Split(countriesEnv, ",") {
			code := strings.ToUpper(strings.TrimSpace(part))
			if len(code) == 2 {
				countries = append(countries, code)
			}
		}
	}

	upstreamHost := strings.TrimSpace(os.Getenv("UPSTREAM_HOST"))
	if upstreamHost == "" {
		upstreamHost = "host.docker.internal"
	}

	httpPort := parseEnvPort("UPSTREAM_HTTP_PORT", 8080)
	httpsPort := parseEnvPort("UPSTREAM_HTTPS_PORT", 8443)

	return Config{
		Enabled:             true,
		Mode:                mode,
		Countries:           normalizeCountries(countries),
		HostRules:           []HostRule{},
		AllowLetsEncrypt:    true,
		AllowLetsEncryptTLS: false, // Disabled by default: Nginx/NPM uses HTTP-01; TLS-ALPN-01 only safe if upstream strictly enforces ALPN
		AllowPrivateIPs:     true,
		AllowUnknownCountry: false,
		AllowedIPs:          []string{},
		BlockedIPs:          []string{},
		UpstreamHost:        upstreamHost,
		UpstreamHTTPPort:    httpPort,
		UpstreamHTTPSPort:   httpsPort,
		BlockActionHTTP:     BlockActionDrop,
		ProxyProtocolHTTPS:  ProxyProtoOff,
		TrustProxyHeaders:     false,
		GeoIPAutoUpdate:       true,
		GeoIPCustomURL:        strings.TrimSpace(os.Getenv("GEOIP_UPDATE_URL")),
		BlockDirectIP:         false,
		BlockThreatIPs:        false,
		BlockTorExits:         false,
		ThreatAutoUpdate:      true,
		AutoBanEnabled:        false,
		AutoBanScanners:       true,
		AutoBanErrors:         true,
		AutoBanBurst:          true,
		AutoBanErrorThreshold: 15,
		AutoBanBurstThreshold: 120,
		AutoBanWindowSec:      60,
		AutoBanDurationMin:    60,
	}
}

func parseEnvPort(key string, fallback int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	p, err := strconv.Atoi(val)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return p
}

// LoadOrCreate loads config from path, or creates it with defaults if it doesn't exist.
func LoadOrCreate(path string) (*Manager, error) {
	m := &Manager{path: path}

	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("invalid config file %s: %w", path, err)
		}
		compiled, err := Compile(cfg)
		if err != nil {
			return nil, fmt.Errorf("invalid config values in %s: %w", path, err)
		}
		m.compiled.Store(compiled)
		return m, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}

	compiled, err := Compile(cfg)
	if err != nil {
		return nil, err
	}
	m.compiled.Store(compiled)

	if err := m.saveLocked(compiled.Config); err != nil {
		return nil, err
	}
	return m, nil
}

// Rules returns the current immutable compiled rule snapshot without locking.
func (m *Manager) Rules() *CompiledRules {
	return m.compiled.Load()
}

// Get returns a deep copy of the current configuration.
func (m *Manager) Get() Config {
	r := m.compiled.Load()
	cfg := r.Config
	cfg.Countries = append([]string{}, cfg.Countries...)
	cfg.AllowedIPs = append([]string{}, cfg.AllowedIPs...)
	cfg.BlockedIPs = append([]string{}, cfg.BlockedIPs...)
	cfg.HostRules = make([]HostRule, len(r.Config.HostRules))
	for i, hr := range r.Config.HostRules {
		hr.Hosts = append([]string{}, hr.Hosts...)
		hr.Countries = append([]string{}, hr.Countries...)
		cfg.HostRules[i] = hr
	}
	return cfg
}

// Update validates, compiles, atomically swaps, and persists a new configuration.
func (m *Manager) Update(cfg Config) (Config, error) {
	compiled, err := Compile(cfg)
	if err != nil {
		return Config{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.saveLocked(compiled.Config); err != nil {
		return Config{}, err
	}
	m.compiled.Store(compiled)
	return m.Get(), nil
}

func (m *Manager) saveLocked(cfg Config) error {
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("writing temp config: %w", err)
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("renaming config: %w", err)
	}
	return nil
}

// Compile validates and normalizes a Config into a CompiledRules snapshot.
func Compile(cfg Config) (*CompiledRules, error) {
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode != ModeAllowlist && cfg.Mode != ModeBlocklist {
		return nil, fmt.Errorf("invalid mode %q: must be 'allowlist' or 'blocklist'", cfg.Mode)
	}

	cfg.BlockActionHTTP = strings.ToLower(strings.TrimSpace(cfg.BlockActionHTTP))
	if cfg.BlockActionHTTP == "" {
		cfg.BlockActionHTTP = BlockActionDrop
	}
	if cfg.BlockActionHTTP != BlockAction403 && cfg.BlockActionHTTP != BlockActionDrop {
		return nil, fmt.Errorf("invalid block_action_http %q: must be 'drop' or '403'", cfg.BlockActionHTTP)
	}

	cfg.ProxyProtocolHTTPS = strings.ToLower(strings.TrimSpace(cfg.ProxyProtocolHTTPS))
	if cfg.ProxyProtocolHTTPS == "" {
		cfg.ProxyProtocolHTTPS = ProxyProtoOff
	}
	if cfg.ProxyProtocolHTTPS != ProxyProtoOff && cfg.ProxyProtocolHTTPS != ProxyProtoV1 && cfg.ProxyProtocolHTTPS != ProxyProtoV2 {
		return nil, fmt.Errorf("invalid proxy_protocol_https %q: must be 'off', 'v1', or 'v2'", cfg.ProxyProtocolHTTPS)
	}

	cfg.UpstreamHost = strings.TrimSpace(cfg.UpstreamHost)
	if cfg.UpstreamHost == "" {
		return nil, errors.New("upstream_host must not be empty")
	}
	if strings.ContainsAny(cfg.UpstreamHost, " \t\r\n/") {
		return nil, errors.New("upstream_host contains invalid characters (use hostname or IP without http://)")
	}

	if cfg.UpstreamHTTPPort < 1 || cfg.UpstreamHTTPPort > 65535 {
		return nil, fmt.Errorf("invalid upstream_http_port: %d", cfg.UpstreamHTTPPort)
	}
	if cfg.UpstreamHTTPSPort < 1 || cfg.UpstreamHTTPSPort > 65535 {
		return nil, fmt.Errorf("invalid upstream_https_port: %d", cfg.UpstreamHTTPSPort)
	}

	cfg.GeoIPCustomURL = strings.TrimSpace(cfg.GeoIPCustomURL)
	if cfg.GeoIPCustomURL != "" && !strings.HasPrefix(cfg.GeoIPCustomURL, "https://") && !strings.HasPrefix(cfg.GeoIPCustomURL, "http://") {
		return nil, errors.New("geoip_custom_url must start with http:// or https://")
	}

	if cfg.AutoBanErrorThreshold == 0 {
		cfg.AutoBanErrorThreshold = 15
	}
	if cfg.AutoBanErrorThreshold < 1 || cfg.AutoBanErrorThreshold > 10000 {
		return nil, fmt.Errorf("invalid auto_ban_error_threshold: %d (must be 1..10000)", cfg.AutoBanErrorThreshold)
	}
	if cfg.AutoBanBurstThreshold == 0 {
		cfg.AutoBanBurstThreshold = 120
	}
	if cfg.AutoBanBurstThreshold < 5 || cfg.AutoBanBurstThreshold > 100000 {
		return nil, fmt.Errorf("invalid auto_ban_burst_threshold: %d (must be 5..100000)", cfg.AutoBanBurstThreshold)
	}
	if cfg.AutoBanWindowSec == 0 {
		cfg.AutoBanWindowSec = 60
	}
	if cfg.AutoBanWindowSec < 10 || cfg.AutoBanWindowSec > 3600 {
		return nil, fmt.Errorf("invalid auto_ban_window_sec: %d (must be 10..3600)", cfg.AutoBanWindowSec)
	}
	if cfg.AutoBanDurationMin == 0 {
		cfg.AutoBanDurationMin = 60
	}
	if cfg.AutoBanDurationMin < 1 || cfg.AutoBanDurationMin > 43200 {
		return nil, fmt.Errorf("invalid auto_ban_duration_min: %d (must be 1..43200)", cfg.AutoBanDurationMin)
	}

	cfg.Countries = normalizeCountries(cfg.Countries)
	countrySet, err := buildCountrySet(cfg.Countries)
	if err != nil {
		return nil, err
	}

	allowedNorm, allowedCIDRs, err := parseIPList(cfg.AllowedIPs)
	if err != nil {
		return nil, fmt.Errorf("IP allowlist: %w", err)
	}
	cfg.AllowedIPs = allowedNorm

	blockedNorm, blockedCIDRs, err := parseIPList(cfg.BlockedIPs)
	if err != nil {
		return nil, fmt.Errorf("IP blocklist: %w", err)
	}
	cfg.BlockedIPs = blockedNorm

	exactHosts := make(map[string]*CompiledHostRule)
	var wildcardHosts []*CompiledHostRule
	seenHosts := make(map[string]struct{}, len(cfg.HostRules))
	cleanHostRules := make([]HostRule, 0, len(cfg.HostRules))

	for i, hr := range cfg.HostRules {
		rawHosts := make([]string, 0, len(hr.Hosts)+1)
		for _, h := range hr.Hosts {
			rawHosts = append(rawHosts, strings.Split(h, ",")...)
		}
		if strings.TrimSpace(hr.Host) != "" {
			rawHosts = append(rawHosts, strings.Split(hr.Host, ",")...)
		}

		ruleHosts := make([]string, 0, len(rawHosts))
		seenInRule := make(map[string]struct{}, len(rawHosts))
		for _, rawH := range rawHosts {
			host := NormalizeHost(rawH)
			if host == "" {
				continue
			}
			if strings.ContainsAny(host, " \t\r\n/") {
				return nil, fmt.Errorf("host rule #%d (%q): invalid hostname (omit http:// and path)", i+1, rawH)
			}
			isWildcard := strings.HasPrefix(host, "*.")
			if isWildcard {
				rest := strings.TrimPrefix(host, "*.")
				if rest == "" || strings.Contains(rest, "*") {
					return nil, fmt.Errorf("host rule #%d (%q): wildcard must be in format *.example.com", i+1, rawH)
				}
			} else if strings.Contains(host, "*") {
				return nil, fmt.Errorf("host rule #%d (%q): wildcard is only supported as prefix *.example.com", i+1, rawH)
			}
			if _, dupLocal := seenInRule[host]; dupLocal {
				continue
			}
			if _, dupGlobal := seenHosts[host]; dupGlobal {
				return nil, fmt.Errorf("duplicate host %q across host rules", host)
			}
			seenInRule[host] = struct{}{}
			seenHosts[host] = struct{}{}
			ruleHosts = append(ruleHosts, host)
		}

		if len(ruleHosts) == 0 {
			return nil, fmt.Errorf("host rule #%d: at least one hostname is required", i+1)
		}

		hrMode := strings.ToLower(strings.TrimSpace(hr.Mode))
		if hrMode != ModeAllowlist && hrMode != ModeBlocklist && hrMode != ModeBypass {
			return nil, fmt.Errorf("host rule #%d: invalid mode %q (must be 'allowlist', 'blocklist', or 'bypass')", i+1, hr.Mode)
		}

		hrCountries := normalizeCountries(hr.Countries)
		hrSet, err := buildCountrySet(hrCountries)
		if err != nil {
			return nil, fmt.Errorf("host rule #%d: %w", i+1, err)
		}

		id := strings.TrimSpace(hr.ID)
		if id == "" {
			id = fmt.Sprintf("hr-%d-%s", i+1, ruleHosts[0])
		}

		clean := HostRule{
			ID:        id,
			Name:      strings.TrimSpace(hr.Name),
			Hosts:     ruleHosts,
			Enabled:   hr.Enabled,
			Mode:      hrMode,
			Countries: hrCountries,
		}
		cleanHostRules = append(cleanHostRules, clean)

		if clean.Enabled {
			for _, host := range ruleHosts {
				isWildcard := strings.HasPrefix(host, "*.")
				chr := &CompiledHostRule{
					Rule:       clean,
					Pattern:    host,
					IsWildcard: isWildcard,
					CountrySet: hrSet,
				}
				if isWildcard {
					chr.Suffix = strings.TrimPrefix(host, "*") // ".example.com"
					wildcardHosts = append(wildcardHosts, chr)
				} else {
					exactHosts[host] = chr
				}
			}
		}
	}
	cfg.HostRules = cleanHostRules

	// Sort wildcards longest-suffix-first so *.sub.example.com beats *.example.com
	sort.Slice(wildcardHosts, func(i, j int) bool {
		return len(wildcardHosts[i].Suffix) > len(wildcardHosts[j].Suffix)
	})

	return &CompiledRules{
		Config:            cfg,
		CountrySet:        countrySet,
		AllowedCIDRs:      allowedCIDRs,
		BlockedCIDRs:      blockedCIDRs,
		ExactHostRules:    exactHosts,
		WildcardHostRules: wildcardHosts,
	}, nil
}

// NormalizeHost strips port, whitespace, trailing dots, and lowercases a hostname.
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	h = strings.TrimRight(h, ".")
	return h
}

// IsLiteralIPHost returns true when raw is empty or represents a bare IPv4/IPv6 address
// (with or without port/brackets) rather than a DNS domain name.
func IsLiteralIPHost(raw string) bool {
	h := NormalizeHost(raw)
	if h == "" {
		return true
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	_, err := netip.ParseAddr(h)
	return err == nil
}

// IsExemptFromExtraSecurity returns true if addr is explicitly allowlisted or (when AllowPrivateIPs is on)
// a private/LAN address, so admins and local networks cannot be locked out by Auto-Ban, Direct-IP, or Threat feeds.
func (r *CompiledRules) IsExemptFromExtraSecurity(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range r.AllowedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range r.BlockedCIDRs {
		if p.Contains(addr) {
			return false
		}
	}
	return r.Config.AllowPrivateIPs && IsPrivateIP(addr)
}

// AnyHostRuleWouldBlock returns true if at least one enabled per-host rule would deny
// this client IP/country. Used by HTTP and TLS proxies to fail closed when a client
// omits or fragments its Host/SNI header (preventing host-rule evasion).
func (r *CompiledRules) AnyHostRuleWouldBlock(addr netip.Addr, countryCode string) bool {
	if !r.Config.Enabled || !r.HasActiveHostRules() {
		return false
	}

	addr = addr.Unmap()
	for _, p := range r.AllowedCIDRs {
		if p.Contains(addr) {
			return false
		}
	}
	for _, p := range r.BlockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	if r.Config.AllowPrivateIPs && IsPrivateIP(addr) {
		return false
	}

	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	checkRule := func(hr *CompiledHostRule) bool {
		if hr.Rule.Mode == ModeBypass {
			return false
		}
		if cc == "" {
			return !r.Config.AllowUnknownCountry
		}
		_, listed := hr.CountrySet[cc]
		if hr.Rule.Mode == ModeAllowlist {
			return !listed
		}
		// blocklist
		return listed
	}

	for _, hr := range r.ExactHostRules {
		if checkRule(hr) {
			return true
		}
	}
	for _, hr := range r.WildcardHostRules {
		if checkRule(hr) {
			return true
		}
	}
	return false
}

// MatchHostRule finds the most specific enabled host rule matching host, or nil.
func (r *CompiledRules) MatchHostRule(host string) *CompiledHostRule {
	h := NormalizeHost(host)
	if h == "" {
		return nil
	}
	if hr, ok := r.ExactHostRules[h]; ok {
		return hr
	}
	for _, whr := range r.WildcardHostRules {
		if strings.HasSuffix(h, whr.Suffix) && len(h) > len(whr.Suffix) {
			return whr
		}
	}
	return nil
}

// Evaluate checks whether an IP with resolved country code is allowed under global rules.
func (r *CompiledRules) Evaluate(addr netip.Addr, countryCode string) Decision {
	return r.EvaluateForHost(addr, countryCode, "")
}

// EvaluateForHost evaluates an IP + country against global rules and any matching per-host rule.
func (r *CompiledRules) EvaluateForHost(addr netip.Addr, countryCode, host string) Decision {
	if !r.Config.Enabled {
		return Decision{Allowed: true, Reason: "disabled"}
	}

	addr = addr.Unmap()

	for _, p := range r.AllowedCIDRs {
		if p.Contains(addr) {
			return Decision{Allowed: true, Reason: "ip_allowlist"}
		}
	}

	for _, p := range r.BlockedCIDRs {
		if p.Contains(addr) {
			return Decision{Allowed: false, Reason: "ip_blocklist"}
		}
	}

	if r.Config.AllowPrivateIPs && IsPrivateIP(addr) {
		return Decision{Allowed: true, Reason: "private_ip"}
	}

	cc := strings.ToUpper(strings.TrimSpace(countryCode))

	// Per-host rule override (if configured & enabled for this hostname)
	if hr := r.MatchHostRule(host); hr != nil {
		matchedLabel := hr.Pattern
		if hr.Rule.Name != "" {
			matchedLabel = hr.Rule.Name + " (" + hr.Pattern + ")"
		}
		if hr.Rule.Mode == ModeBypass {
			return Decision{Allowed: true, Reason: "host_rule_bypass", MatchedHost: matchedLabel}
		}
		if cc == "" {
			if r.Config.AllowUnknownCountry {
				return Decision{Allowed: true, Reason: "unknown_allowed", MatchedHost: matchedLabel}
			}
			return Decision{Allowed: false, Reason: "unknown_blocked", MatchedHost: matchedLabel}
		}
		_, listed := hr.CountrySet[cc]
		if hr.Rule.Mode == ModeAllowlist {
			if listed {
				return Decision{Allowed: true, Reason: "host_rule_allowed", MatchedHost: matchedLabel}
			}
			return Decision{Allowed: false, Reason: "host_rule_blocked", MatchedHost: matchedLabel}
		}
		// Host rule blocklist
		if listed {
			return Decision{Allowed: false, Reason: "host_rule_blocked", MatchedHost: matchedLabel}
		}
		return Decision{Allowed: true, Reason: "host_rule_allowed", MatchedHost: matchedLabel}
	}

	// Global country rule
	if cc == "" {
		if r.Config.AllowUnknownCountry {
			return Decision{Allowed: true, Reason: "unknown_allowed"}
		}
		return Decision{Allowed: false, Reason: "unknown_blocked"}
	}

	_, listed := r.CountrySet[cc]
	if r.Config.Mode == ModeAllowlist {
		if listed {
			return Decision{Allowed: true, Reason: "country_allowed"}
		}
		return Decision{Allowed: false, Reason: "country_blocked"}
	}

	// Global blocklist mode
	if listed {
		return Decision{Allowed: false, Reason: "country_blocked"}
	}
	return Decision{Allowed: true, Reason: "country_allowed"}
}

func buildCountrySet(countries []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(countries))
	for _, c := range countries {
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, fmt.Errorf("invalid country code: %q", c)
		}
		set[c] = struct{}{}
	}
	return set, nil
}

func normalizeCountries(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.ToUpper(strings.TrimSpace(raw))
		if c == "" {
			continue
		}
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func parseIPList(entries []string) ([]string, []netip.Prefix, error) {
	seen := make(map[string]struct{}, len(entries))
	normalized := make([]string, 0, len(entries))
	prefixes := make([]netip.Prefix, 0, len(entries))

	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid CIDR entry %q", s)
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid IP address %q", s)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}

		canonical := prefix.String()
		if !strings.Contains(s, "/") {
			canonical = prefix.Addr().String()
		}
		if _, ok := seen[canonical]; !ok {
			seen[canonical] = struct{}{}
			normalized = append(normalized, canonical)
			prefixes = append(prefixes, prefix)
		}
	}

	return normalized, prefixes, nil
}
