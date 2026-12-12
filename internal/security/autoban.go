package security

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxTrackedIPs = 10000
	maxActiveBans = 10000
	scannerBanThreshold = 2
)

// AutoBanSettings holds runtime thresholds evaluated by AutoBanner.
type AutoBanSettings struct {
	Enabled        bool
	Scanners       bool
	Errors         bool
	Burst          bool
	ErrorThreshold int
	BurstThreshold int
	WindowSec      int
	DurationMin    int
}

// BanEntry describes an active temporary IP ban.
type BanEntry struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	Reason      string `json:"reason"`
	BannedAt    string `json:"banned_at"`
	ExpiresAt   string `json:"expires_at"`
	RemainingS  int64  `json:"remaining_sec"`
}

type banRecord struct {
	countryCode string
	reason      string
	bannedAt    time.Time
	expiresAt   time.Time
}

type ipCounter struct {
	windowStart time.Time
	burst       int
	errors      int
	scanners    int
}

// AutoBanner provides bounded, lock-safe, in-memory temporary IP banning
// (Fail2Ban-light) for HTTP scanner traps, HTTP error spikes, and Port 80/443 burst floods.
type AutoBanner struct {
	mu       sync.RWMutex
	bans     map[netip.Addr]banRecord
	counters map[netip.Addr]*ipCounter
	nowFn    func() time.Time
}

// NewAutoBanner constructs an empty AutoBanner.
func NewAutoBanner() *AutoBanner {
	return &AutoBanner{
		bans:     make(map[netip.Addr]banRecord),
		counters: make(map[netip.Addr]*ipCounter),
		nowFn:    time.Now,
	}
}

// IsBanned checks if addr currently has an active temporary ban.
func (a *AutoBanner) IsBanned(addr netip.Addr) (bool, string) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false, ""
	}
	now := a.nowFn()

	a.mu.RLock()
	rec, ok := a.bans[addr]
	a.mu.RUnlock()
	if !ok {
		return false, ""
	}
	if now.After(rec.expiresAt) {
		a.mu.Lock()
		if cur, exists := a.bans[addr]; exists && now.After(cur.expiresAt) {
			delete(a.bans, addr)
		}
		a.mu.Unlock()
		return false, ""
	}
	return true, rec.reason
}

// RecordConnection increments the per-IP connection/request burst counter on Port 80 & 443.
// Returns true if this event triggered a new temporary ban.
func (a *AutoBanner) RecordConnection(addr netip.Addr, countryCode string, cfg AutoBanSettings) bool {
	if !cfg.Enabled || !cfg.Burst || cfg.BurstThreshold <= 0 {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	return a.bumpAndMaybeBan(addr, countryCode, cfg, "burst", cfg.BurstThreshold, "auto_ban_burst")
}

// RecordScannerHit increments the HTTP scanner-probe counter for addr on Port 80.
// Returns true if this hit triggered a temporary ban across both Port 80 and Port 443.
func (a *AutoBanner) RecordScannerHit(addr netip.Addr, countryCode string, cfg AutoBanSettings) bool {
	if !cfg.Enabled || !cfg.Scanners {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	return a.bumpAndMaybeBan(addr, countryCode, cfg, "scanner", scannerBanThreshold, "auto_ban_scanner")
}

// RecordHTTPError increments the HTTP 401/403/404 error counter for addr on Port 80.
// Returns true if this error triggered a temporary ban across both Port 80 and Port 443.
func (a *AutoBanner) RecordHTTPError(addr netip.Addr, countryCode string, cfg AutoBanSettings) bool {
	if !cfg.Enabled || !cfg.Errors || cfg.ErrorThreshold <= 0 {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	return a.bumpAndMaybeBan(addr, countryCode, cfg, "error", cfg.ErrorThreshold, "auto_ban_errors")
}

func (a *AutoBanner) bumpAndMaybeBan(addr netip.Addr, countryCode string, cfg AutoBanSettings, kind string, threshold int, reason string) bool {
	window := time.Duration(cfg.WindowSec) * time.Second
	if window < 10*time.Second {
		window = 60 * time.Second
	}
	duration := time.Duration(cfg.DurationMin) * time.Minute
	if duration < time.Minute {
		duration = 60 * time.Minute
	}

	now := a.nowFn()
	a.mu.Lock()
	defer a.mu.Unlock()

	if rec, banned := a.bans[addr]; banned && now.Before(rec.expiresAt) {
		return false
	}

	// Bound counter map memory under distributed scans
	if len(a.counters) >= maxTrackedIPs {
		for k, v := range a.counters {
			if now.Sub(v.windowStart) > window {
				delete(a.counters, k)
			}
		}
		if len(a.counters) >= maxTrackedIPs {
			var oldestIP netip.Addr
			var oldestT time.Time
			for k, v := range a.counters {
				if !oldestIP.IsValid() || v.windowStart.Before(oldestT) {
					oldestIP = k
					oldestT = v.windowStart
				}
			}
			if oldestIP.IsValid() {
				delete(a.counters, oldestIP)
			}
		}
	}

	c, ok := a.counters[addr]
	if !ok || now.Sub(c.windowStart) > window {
		c = &ipCounter{windowStart: now}
		a.counters[addr] = c
	}

	var count int
	switch kind {
	case "burst":
		c.burst++
		count = c.burst
	case "scanner":
		c.scanners++
		count = c.scanners
	case "error":
		c.errors++
		count = c.errors
	}

	if count < threshold {
		return false
	}

	delete(a.counters, addr)
	a.banLocked(addr, countryCode, reason, now, duration)
	return true
}

func (a *AutoBanner) banLocked(addr netip.Addr, countryCode, reason string, now time.Time, duration time.Duration) {
	if len(a.bans) >= maxActiveBans {
		for k, v := range a.bans {
			if now.After(v.expiresAt) {
				delete(a.bans, k)
			}
		}
		if len(a.bans) >= maxActiveBans {
			var oldestIP netip.Addr
			var oldestExp time.Time
			for k, v := range a.bans {
				if !oldestIP.IsValid() || v.expiresAt.Before(oldestExp) {
					oldestIP = k
					oldestExp = v.expiresAt
				}
			}
			if oldestIP.IsValid() {
				delete(a.bans, oldestIP)
			}
		}
	}

	a.bans[addr] = banRecord{
		countryCode: strings.ToUpper(strings.TrimSpace(countryCode)),
		reason:      reason,
		bannedAt:    now,
		expiresAt:   now.Add(duration),
	}
}

// ActiveBans returns all non-expired bans sorted newest-first.
func (a *AutoBanner) ActiveBans() []BanEntry {
	now := a.nowFn()
	a.mu.Lock()
	defer a.mu.Unlock()

	out := make([]BanEntry, 0, len(a.bans))
	for ip, rec := range a.bans {
		if now.After(rec.expiresAt) {
			delete(a.bans, ip)
			continue
		}
		rem := int64(rec.expiresAt.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		out = append(out, BanEntry{
			IP:          ip.String(),
			CountryCode: rec.countryCode,
			Reason:      rec.reason,
			BannedAt:    rec.bannedAt.UTC().Format(time.RFC3339),
			ExpiresAt:   rec.expiresAt.UTC().Format(time.RFC3339),
			RemainingS:  rem,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BannedAt > out[j].BannedAt
	})
	return out
}

// Unban removes a single IP from the temporary ban table.
func (a *AutoBanner) Unban(rawIP string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	a.mu.Lock()
	defer a.mu.Unlock()
	_, existed := a.bans[addr]
	delete(a.bans, addr)
	delete(a.counters, addr)
	return existed
}

// Clear removes all active temporary bans and counters.
func (a *AutoBanner) Clear() {
	a.mu.Lock()
	a.bans = make(map[netip.Addr]banRecord)
	a.counters = make(map[netip.Addr]*ipCounter)
	a.mu.Unlock()
}

// scannerProbeSubstrings catches high-confidence automated exploit/scanner paths on Port 80.
// Legitimate web apps never serve these paths on HTTP; Let's Encrypt /.well-known/acme-challenge/
// is evaluated before this check and can never trigger it.
var scannerProbePrefixes = []string{
	"/.env",
	"/.git/",
	"/.git",
	"/.svn/",
	"/.hg/",
	"/.htaccess",
	"/.htpasswd",
	"/.ds_store",
	"/wp-login.php",
	"/wp-admin",
	"/xmlrpc.php",
	"/phpmyadmin",
	"/pma/",
	"/cgi-bin/",
	"/boaform/",
	"/vendor/phpunit/",
	"/actuator/env",
	"/actuator/heapdump",
	"/eval-stdin.php",
}

var scannerProbeContains = []string{
	"/@fs/",
	"/proc/self/",
	"/etc/passwd",
	"/etc/shadow",
	"../",
	"%2e%2e",
	"/.env",
	"/.git/",
	"phpunit/src/util/php/eval-stdin.php",
}

// IsHTTPScannerProbe returns true if path or rawURI matches a well-known automated exploit/scanner probe.
func IsHTTPScannerProbe(path, rawURI string) bool {
	check := func(s string) bool {
		if s == "" {
			return false
		}
		low := strings.ToLower(s)
		// Strip query string for prefix checks
		pathOnly := low
		if idx := strings.IndexByte(pathOnly, '?'); idx >= 0 {
			pathOnly = pathOnly[:idx]
		}
		for _, pfx := range scannerProbePrefixes {
			if pathOnly == pfx || strings.HasPrefix(pathOnly, pfx+"/") || strings.HasPrefix(pathOnly, pfx+".") {
				return true
			}
			if strings.HasSuffix(pfx, "/") && strings.HasPrefix(pathOnly, pfx) {
				return true
			}
		}
		for _, sub := range scannerProbeContains {
			if strings.Contains(low, sub) {
				return true
			}
		}
		return false
	}
	return check(path) || check(rawURI)
}
