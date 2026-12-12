package security

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"easy-geoblock-proxy/internal/config"
)

const (
	maxThreatDownloadBytes = 10 * 1024 * 1024 // 10 MB per feed cap
	maxThreatIPs           = 250000
	maxThreatCIDRs         = 50000
)

// ThreatListInfo reports metadata about the loaded known-attacker and Tor exit lists.
type ThreatListInfo struct {
	ThreatLoaded    bool   `json:"threat_loaded"`
	ThreatIPCount   int    `json:"threat_ip_count"`
	ThreatCIDRCount int    `json:"threat_cidr_count"`
	ThreatSource    string `json:"threat_source"`
	ThreatUpdatedAt string `json:"threat_updated_at"`
	ThreatError     string `json:"threat_error,omitempty"`

	TorLoaded    bool   `json:"tor_loaded"`
	TorIPCount   int    `json:"tor_ip_count"`
	TorSource    string `json:"tor_source"`
	TorUpdatedAt string `json:"tor_updated_at"`
	TorError     string `json:"tor_error,omitempty"`
}

type threatSnapshot struct {
	threatIPs   map[netip.Addr]struct{}
	threatCIDRs []netip.Prefix
	torIPs      map[netip.Addr]struct{}
	info        ThreatListInfo
}

type feedSpec struct {
	name string
	urls []string // All URLs in a feedSpec are merged; if every URL fails, try next fallback feedSpec
}

// ThreatService manages lock-free IP/CIDR lookups and automatic updating with fallbacks
// for known-attacker blocklists and Tor exit node lists.
type ThreatService struct {
	dataDir    string
	mu         sync.Mutex
	snap       atomic.Pointer[threatSnapshot]
	httpClient *http.Client

	threatFeeds []feedSpec
	torFeeds    []feedSpec
}

// DefaultThreatFeeds returns primary + fallback open-source known-attacker IP/CIDR feeds (zero API key required).
func DefaultThreatFeeds() []feedSpec {
	return []feedSpec{
		{
			name: "Spamhaus DROP + IPsum Level 3",
			urls: []string{
				"https://www.spamhaus.org/drop/drop.txt",
				"https://www.spamhaus.org/drop/dropv6.txt",
				"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
			},
		},
		{
			name: "CINS Army Badguys (fallback)",
			urls: []string{
				"https://cinsscore.com/list/ci-badguys.txt",
			},
		},
		{
			name: "FireHOL Level 1 GitHub (fallback)",
			urls: []string{
				"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
			},
		},
	}
}

// DefaultTorFeeds returns primary + fallback Tor exit node feeds (zero API key required).
func DefaultTorFeeds() []feedSpec {
	return []feedSpec{
		{
			name: "Tor Project Bulk Exit List",
			urls: []string{"https://check.torproject.org/torbulkexitlist"},
		},
		{
			name: "SecOps Tor Exit Mirror (fallback)",
			urls: []string{"https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"},
		},
		{
			name: "dan.me.uk Tor Exit List (fallback)",
			urls: []string{"https://www.dan.me.uk/torlist/?exit"},
		},
	}
}

// NewThreatService initializes ThreatService and loads any locally cached threat/Tor lists from dataDir.
func NewThreatService(dataDir string) *ThreatService {
	baseDialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	safeTransport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if isRestrictedFeedIP(ip) {
					return nil, fmt.Errorf("refusing threat feed download from restricted address %s", ip.String())
				}
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	s := &ThreatService{
		dataDir:     dataDir,
		threatFeeds: DefaultThreatFeeds(),
		torFeeds:    DefaultTorFeeds(),
		httpClient: &http.Client{
			Timeout:   60 * time.Second,
			Transport: safeTransport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
					return fmt.Errorf("unsupported redirect scheme: %s", req.URL.Scheme)
				}
				return nil
			},
		},
	}

	initial := &threatSnapshot{
		threatIPs: make(map[netip.Addr]struct{}),
		torIPs:    make(map[netip.Addr]struct{}),
	}
	s.loadCachedLocked(initial)
	s.snap.Store(initial)
	return s
}

func isRestrictedFeedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func (s *ThreatService) threatCachePath() string { return filepath.Join(s.dataDir, "threat-ips.txt") }
func (s *ThreatService) torCachePath() string    { return filepath.Join(s.dataDir, "tor-exits.txt") }

func (s *ThreatService) loadCachedLocked(dst *threatSnapshot) {
	if s.dataDir == "" {
		return
	}
	if data, err := os.ReadFile(s.threatCachePath()); err == nil && len(data) > 0 {
		ips, cidrs := ParseIPOrCIDRList(data)
		if len(ips) > 0 || len(cidrs) > 0 {
			dst.threatIPs = ips
			dst.threatCIDRs = cidrs
			dst.info.ThreatLoaded = true
			dst.info.ThreatIPCount = len(ips)
			dst.info.ThreatCIDRCount = len(cidrs)
			dst.info.ThreatSource = "Cached threat list"
			if fi, serr := os.Stat(s.threatCachePath()); serr == nil {
				dst.info.ThreatUpdatedAt = fi.ModTime().UTC().Format(time.RFC3339)
			}
		}
	}
	if data, err := os.ReadFile(s.torCachePath()); err == nil && len(data) > 0 {
		ips, _ := ParseIPOrCIDRList(data)
		if len(ips) > 0 {
			dst.torIPs = ips
			dst.info.TorLoaded = true
			dst.info.TorIPCount = len(ips)
			dst.info.TorSource = "Cached Tor exit list"
			if fi, serr := os.Stat(s.torCachePath()); serr == nil {
				dst.info.TorUpdatedAt = fi.ModTime().UTC().Format(time.RFC3339)
			}
		}
	}
}

// IsThreatIP returns true if addr matches the loaded known-attacker IP or CIDR list.
func (s *ThreatService) IsThreatIP(addr netip.Addr) bool {
	snap := s.snap.Load()
	if snap == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if _, ok := snap.threatIPs[addr]; ok {
		return true
	}
	for _, p := range snap.threatCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsTorExit returns true if addr matches the loaded Tor exit node list.
func (s *ThreatService) IsTorExit(addr netip.Addr) bool {
	snap := s.snap.Load()
	if snap == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	_, ok := snap.torIPs[addr]
	return ok
}

// Info returns metadata about the currently loaded lists.
func (s *ThreatService) Info() ThreatListInfo {
	snap := s.snap.Load()
	if snap == nil {
		return ThreatListInfo{}
	}
	return snap.info
}

// Update downloads fresh known-attacker and/or Tor exit lists using primary feeds with automatic fallbacks.
func (s *ThreatService) Update(ctx context.Context, updateThreats, updateTor bool) (ThreatListInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.snap.Load()
	next := &threatSnapshot{
		threatIPs:   prev.threatIPs,
		threatCIDRs: prev.threatCIDRs,
		torIPs:      prev.torIPs,
		info:        prev.info,
	}

	var errs []string

	if updateThreats {
		ips, cidrs, raw, source, err := s.fetchFirstWorking(ctx, s.threatFeeds)
		if err != nil {
			next.info.ThreatError = err.Error()
			errs = append(errs, "threat list: "+err.Error())
		} else {
			next.threatIPs = ips
			next.threatCIDRs = cidrs
			next.info.ThreatLoaded = true
			next.info.ThreatIPCount = len(ips)
			next.info.ThreatCIDRCount = len(cidrs)
			next.info.ThreatSource = source
			next.info.ThreatUpdatedAt = time.Now().UTC().Format(time.RFC3339)
			next.info.ThreatError = ""
			s.saveCacheLocked(s.threatCachePath(), raw)
		}
	}

	if updateTor {
		ips, _, raw, source, err := s.fetchFirstWorking(ctx, s.torFeeds)
		if err != nil {
			next.info.TorError = err.Error()
			errs = append(errs, "tor list: "+err.Error())
		} else {
			next.torIPs = ips
			next.info.TorLoaded = true
			next.info.TorIPCount = len(ips)
			next.info.TorSource = source
			next.info.TorUpdatedAt = time.Now().UTC().Format(time.RFC3339)
			next.info.TorError = ""
			s.saveCacheLocked(s.torCachePath(), raw)
		}
	}

	s.snap.Store(next)
	if len(errs) > 0 {
		return next.info, errors.New(strings.Join(errs, "; "))
	}
	return next.info, nil
}

func (s *ThreatService) fetchFirstWorking(ctx context.Context, feeds []feedSpec) (map[netip.Addr]struct{}, []netip.Prefix, []byte, string, error) {
	var lastErr error
	for _, feed := range feeds {
		var merged bytes.Buffer
		successCount := 0
		for _, u := range feed.urls {
			data, err := s.download(ctx, u)
			if err != nil {
				lastErr = err
				continue
			}
			merged.Write(data)
			merged.WriteByte('\n')
			successCount++
		}
		if successCount == 0 {
			continue
		}
		ips, cidrs := ParseIPOrCIDRList(merged.Bytes())
		if len(ips) == 0 && len(cidrs) == 0 {
			lastErr = fmt.Errorf("feed %q returned 0 valid public entries", feed.name)
			continue
		}
		return ips, cidrs, merged.Bytes(), feed.name, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no feeds configured")
	}
	return nil, nil, nil, "", lastErr
}

func (s *ThreatService) download(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "x-easy-geolocation-proxy/1.0")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxThreatDownloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxThreatDownloadBytes {
		return nil, fmt.Errorf("feed exceeds %d MB cap", maxThreatDownloadBytes/(1024*1024))
	}
	return data, nil
}

func (s *ThreatService) saveCacheLocked(path string, raw []byte) {
	if s.dataDir == "" || len(raw) == 0 {
		return
	}
	if err := os.MkdirAll(s.dataDir, 0o755); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// ParseIPOrCIDRList parses plain IP/CIDR blocklists (Spamhaus DROP, IPsum, CINS, FireHOL, Tor)
// while strictly discarding comments, invalid entries, overly broad prefixes, and ANY private/LAN/loopback ranges
// so an external blocklist can never accidentally block local or private networks.
func ParseIPOrCIDRList(raw []byte) (map[netip.Addr]struct{}, []netip.Prefix) {
	ips := make(map[netip.Addr]struct{})
	seenCIDRs := make(map[netip.Prefix]struct{})
	var cidrs []netip.Prefix

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		token := fields[0]

		if strings.Contains(token, "/") {
			if len(cidrs) >= maxThreatCIDRs {
				continue
			}
			p, err := netip.ParsePrefix(token)
			if err != nil {
				continue
			}
			p = p.Masked()
			if !isSafePublicThreatPrefix(p) {
				continue
			}
			if p.IsSingleIP() {
				if len(ips) < maxThreatIPs {
					ips[p.Addr().Unmap()] = struct{}{}
				}
				continue
			}
			if _, exists := seenCIDRs[p]; !exists {
				seenCIDRs[p] = struct{}{}
				cidrs = append(cidrs, p)
			}
			continue
		}

		if len(ips) >= maxThreatIPs {
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if isUnsafeThreatAddr(addr) {
			continue
		}
		ips[addr] = struct{}{}
	}

	return ips, cidrs
}

func isUnsafeThreatAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	return config.IsPrivateIP(addr) || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

var reservedSafetyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func isSafePublicThreatPrefix(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	// Reject absurdly broad prefixes that could accidentally wipe out huge portions of the internet
	if p.Addr().Is4() && p.Bits() < 8 {
		return false
	}
	if p.Addr().Is6() && p.Bits() < 16 {
		return false
	}
	for _, r := range reservedSafetyPrefixes {
		if p.Overlaps(r) {
			return false
		}
	}
	return true
}
