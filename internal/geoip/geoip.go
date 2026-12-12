package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

	"github.com/oschwald/maxminddb-golang"
)

const (
	MaxDownloadSize = 100 * 1024 * 1024 // 100 MB safety cap
	IPLocateURL     = "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-country/ip-to-country.mmdb"
)

// Info describes the currently loaded GeoIP database.
type Info struct {
	Loaded       bool   `json:"loaded"`
	DatabaseType string `json:"database_type"`
	Description  string `json:"description"`
	BuildDate    string `json:"build_date"`
	SizeBytes    int64  `json:"size_bytes"`
	Source       string `json:"source"`
	UpdatedAt    string `json:"updated_at"`
	Error        string `json:"error,omitempty"`
}

// LookupResult holds the country code and name for an IP.
type LookupResult struct {
	CountryCode string
	CountryName string
}

type dbSnapshot struct {
	reader *maxminddb.Reader
	info   Info
}

// Service provides lock-free GeoIP lookups and atomic database reloading/updating.
type Service struct {
	dbPath      string
	defaultPath string
	mu          sync.Mutex
	snap        atomic.Pointer[dbSnapshot]
	httpClient  *http.Client
}

// flexibleRecord supports MaxMind GeoLite2, DB-IP Lite, sapics, and IPLocate MMDB schemas.
type flexibleRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"registered_country"`
	// IPLocate top-level fields
	CountryCode string `maxminddb:"country_code"`
	CountryName string `maxminddb:"country_name"`
}

// NewService initializes the GeoIP service, seeding dbPath from defaultPath if needed.
func NewService(dbPath, defaultPath string) *Service {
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
				if isBlockedDownloadIP(ip) {
					return nil, fmt.Errorf("refusing GeoIP download from restricted address %s", ip.String())
				}
			}
			// Dial the first validated IP directly to prevent DNS rebinding between lookup and connect
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	s := &Service{
		dbPath:      dbPath,
		defaultPath: defaultPath,
		httpClient: &http.Client{
			Timeout:   90 * time.Second,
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

	if err := s.ensureAndLoad(); err != nil {
		s.snap.Store(&dbSnapshot{
			info: Info{
				Loaded: false,
				Error:  err.Error(),
			},
		})
	}
	return s
}

// isBlockedDownloadIP blocks loopback, link-local / cloud metadata (169.254.x.x, fe80::),
// multicast, and unspecified addresses to prevent SSRF via GeoIPCustomURL or redirects.
func isBlockedDownloadIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func (s *Service) ensureAndLoad() error {
	if _, err := os.Stat(s.dbPath); errors.Is(err, os.ErrNotExist) && s.defaultPath != "" {
		if data, rerr := os.ReadFile(s.defaultPath); rerr == nil && len(data) > 0 {
			if err := os.MkdirAll(filepath.Dir(s.dbPath), 0o755); err == nil {
				_ = os.WriteFile(s.dbPath, data, 0o644)
			}
			return s.LoadBytes(data, "Bundled DB-IP Lite (CC BY 4.0)")
		}
	}

	data, err := os.ReadFile(s.dbPath)
	if err != nil {
		if s.defaultPath != "" {
			if fallback, ferr := os.ReadFile(s.defaultPath); ferr == nil && len(fallback) > 0 {
				return s.LoadBytes(fallback, "Bundled DB-IP Lite (CC BY 4.0)")
			}
		}
		return fmt.Errorf("GeoIP database not found (%s)", s.dbPath)
	}
	return s.LoadBytes(data, "Local GeoIP database")
}

// LoadBytes validates an MMDB byte slice and atomically swaps it in as active.
func (s *Service) LoadBytes(data []byte, source string) error {
	reader, err := maxminddb.FromBytes(data)
	if err != nil {
		return fmt.Errorf("invalid MMDB file: %w", err)
	}

	// Quick sanity lookup to ensure it's readable
	var rec flexibleRecord
	if err := reader.Lookup(net.ParseIP("8.8.8.8"), &rec); err != nil {
		_ = reader.Close()
		return fmt.Errorf("MMDB validation lookup failed: %w", err)
	}

	meta := reader.Metadata
	desc := meta.Description["en"]
	if desc == "" {
		for _, v := range meta.Description {
			desc = v
			break
		}
	}
	buildDate := ""
	if meta.BuildEpoch > 0 {
		buildDate = time.Unix(int64(meta.BuildEpoch), 0).UTC().Format("2006-01-02")
	}

	info := Info{
		Loaded:       true,
		DatabaseType: meta.DatabaseType,
		Description:  desc,
		BuildDate:    buildDate,
		SizeBytes:    int64(len(data)),
		Source:       source,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	s.snap.Store(&dbSnapshot{
		reader: reader,
		info:   info,
	})
	return nil
}

// SaveAndLoad validates MMDB bytes, writes them atomically to disk, and activates them.
func (s *Service) SaveAndLoad(raw []byte, source string) (Info, error) {
	mmdbBytes, err := extractMMDB(raw)
	if err != nil {
		return Info{}, err
	}

	// Validate before touching disk
	testReader, err := maxminddb.FromBytes(mmdbBytes)
	if err != nil {
		return Info{}, fmt.Errorf("downloaded file is not a valid MMDB database: %w", err)
	}
	var rec flexibleRecord
	if err := testReader.Lookup(net.ParseIP("8.8.8.8"), &rec); err != nil {
		_ = testReader.Close()
		return Info{}, fmt.Errorf("MMDB validation failed: %w", err)
	}
	_ = testReader.Close()

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.dbPath), 0o755); err != nil {
		return Info{}, fmt.Errorf("failed to create directory: %w", err)
	}
	tmp := s.dbPath + ".tmp"
	if err := os.WriteFile(tmp, mmdbBytes, 0o644); err != nil {
		return Info{}, fmt.Errorf("failed to save database: %w", err)
	}
	if err := os.Rename(tmp, s.dbPath); err != nil {
		_ = os.Remove(tmp)
		return Info{}, fmt.Errorf("failed to activate database: %w", err)
	}

	if err := s.LoadBytes(mmdbBytes, source); err != nil {
		return Info{}, err
	}
	return s.Info(), nil
}

// Lookup resolves a netip.Addr to its ISO-3166-1 alpha-2 country code.
func (s *Service) Lookup(addr netip.Addr) LookupResult {
	snap := s.snap.Load()
	if snap == nil || snap.reader == nil || !addr.IsValid() {
		return LookupResult{}
	}

	addr = addr.Unmap()
	ip := net.IP(addr.AsSlice())

	var rec flexibleRecord
	if err := snap.reader.Lookup(ip, &rec); err != nil {
		return LookupResult{}
	}

	code := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
	name := rec.Country.Names["en"]

	if code == "" {
		code = strings.ToUpper(strings.TrimSpace(rec.RegisteredCountry.ISOCode))
		if name == "" {
			name = rec.RegisteredCountry.Names["en"]
		}
	}

	if code == "" {
		code = strings.ToUpper(strings.TrimSpace(rec.CountryCode))
		if name == "" {
			name = rec.CountryName
		}
	}

	return LookupResult{
		CountryCode: code,
		CountryName: name,
	}
}

// Info returns metadata about the currently loaded GeoIP database.
func (s *Service) Info() Info {
	snap := s.snap.Load()
	if snap == nil {
		return Info{Loaded: false}
	}
	return snap.info
}

// Update downloads and activates the latest GeoIP database.
// If customURL is non-empty, it downloads from there; otherwise it tries DB-IP Lite (current & previous month) and falls back to IPLocate.
func (s *Service) Update(ctx context.Context, customURL string) (Info, error) {
	customURL = strings.TrimSpace(customURL)
	if customURL != "" {
		data, err := s.download(ctx, customURL)
		if err != nil {
			return Info{}, fmt.Errorf("download from custom URL failed: %w", err)
		}
		return s.SaveAndLoad(data, customURL)
	}

	now := time.Now().UTC()
	prev := now.AddDate(0, -1, 0)
	candidates := []struct {
		url    string
		source string
	}{
		{
			url:    fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", now.Format("2006-01")),
			source: fmt.Sprintf("DB-IP Lite %s (CC BY 4.0)", now.Format("2006-01")),
		},
		{
			url:    fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", prev.Format("2006-01")),
			source: fmt.Sprintf("DB-IP Lite %s (CC BY 4.0)", prev.Format("2006-01")),
		},
		{
			url:    IPLocateURL,
			source: "IPLocate GitHub (CC BY-SA 4.0)",
		},
	}

	var lastErr error
	for _, c := range candidates {
		data, err := s.download(ctx, c.url)
		if err != nil {
			lastErr = err
			continue
		}
		info, err := s.SaveAndLoad(data, c.source)
		if err != nil {
			lastErr = err
			continue
		}
		return info, nil
	}

	return Info{}, fmt.Errorf("automatic GeoIP update failed: %w", lastErr)
}

func (s *Service) download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "easy-geoblock-proxy/1.0")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}

	limited := io.LimitReader(resp.Body, MaxDownloadSize+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxDownloadSize {
		return nil, fmt.Errorf("file exceeds %d MB size limit", MaxDownloadSize/(1024*1024))
	}
	return data, nil
}

// extractMMDB transparently handles raw .mmdb, .mmdb.gz, and .tar.gz archives containing a .mmdb file.
func extractMMDB(raw []byte) ([]byte, error) {
	if len(raw) < 4 {
		return nil, errors.New("file is too small")
	}

	// Check gzip magic header 0x1f 0x8b
	if raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("gzip decompression failed: %w", err)
		}
		defer gz.Close()

		decompressed, err := io.ReadAll(io.LimitReader(gz, MaxDownloadSize+1))
		if err != nil {
			return nil, fmt.Errorf("gzip read error: %w", err)
		}
		if len(decompressed) > MaxDownloadSize {
			return nil, errors.New("decompressed file exceeds size limit")
		}

		// Could be a .tar.gz (e.g., MaxMind GeoLite2 archive)
		if mmdb, ok := tryExtractTarMMDB(decompressed); ok {
			return mmdb, nil
		}
		return decompressed, nil
	}

	// Could be an uncompressed tar
	if mmdb, ok := tryExtractTarMMDB(raw); ok {
		return mmdb, nil
	}

	return raw, nil
}

func tryExtractTarMMDB(data []byte) ([]byte, bool) {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, false
		}
		if hdr.Typeflag == tar.TypeReg && strings.HasSuffix(strings.ToLower(hdr.Name), ".mmdb") {
			b, err := io.ReadAll(io.LimitReader(tr, MaxDownloadSize+1))
			if err == nil && len(b) > 0 && len(b) <= MaxDownloadSize {
				return b, true
			}
			return nil, false
		}
	}
}
