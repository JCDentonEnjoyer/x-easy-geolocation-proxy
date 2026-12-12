package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtractMMDBFormats(t *testing.T) {
	payload := []byte("MOCK-MMDB-PAYLOAD-DATA")

	// Raw bytes
	out, err := extractMMDB(payload)
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("raw extract failed: %v", err)
	}

	// Gzipped .mmdb.gz
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(payload)
	_ = gw.Close()

	out, err = extractMMDB(gzBuf.Bytes())
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("gzip extract failed: %v", err)
	}

	// .tar.gz containing nested folder/GeoLite2-Country.mmdb
	var tarGzBuf bytes.Buffer
	gw2 := gzip.NewWriter(&tarGzBuf)
	tw := tar.NewWriter(gw2)
	_ = tw.WriteHeader(&tar.Header{
		Name:     "GeoLite2-Country_20261201/GeoLite2-Country.mmdb",
		Mode:     0o644,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gw2.Close()

	out, err = extractMMDB(tarGzBuf.Bytes())
	if err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("tar.gz extract failed: %v", err)
	}
}

func TestRealGeoIPDatabaseLookup(t *testing.T) {
	dbFile := os.Getenv("TEST_GEOIP_DB")
	if dbFile == "" {
		t.Skip("TEST_GEOIP_DB not set")
	}

	tmpDB := filepath.Join(t.TempDir(), "geoip.mmdb")
	svc := NewService(tmpDB, dbFile)

	info := svc.Info()
	if !info.Loaded || info.SizeBytes == 0 {
		t.Fatalf("expected GeoIP DB loaded, got: %+v", info)
	}

	// 8.8.8.8 (Google DNS) -> US
	resUS := svc.Lookup(netip.MustParseAddr("8.8.8.8"))
	if resUS.CountryCode != "US" {
		t.Errorf("8.8.8.8 expected US, got %+v", resUS)
	}

	// IPv4-mapped IPv6 for 8.8.8.8 -> US
	resMapped := svc.Lookup(netip.MustParseAddr("::ffff:8.8.8.8"))
	if resMapped.CountryCode != "US" {
		t.Errorf("::ffff:8.8.8.8 expected US, got %+v", resMapped)
	}

	// 193.99.144.80 (heise.de) -> DE
	resDE := svc.Lookup(netip.MustParseAddr("193.99.144.80"))
	if resDE.CountryCode != "DE" {
		t.Errorf("193.99.144.80 expected DE, got %+v", resDE)
	}

	// IPv6 Google DNS (anycast: US/CA depending on provider, must resolve to a non-DE country)
	resV6 := svc.Lookup(netip.MustParseAddr("2001:4860:4860::8888"))
	if resV6.CountryCode == "" || resV6.CountryCode == "DE" {
		t.Errorf("2001:4860:4860::8888 expected non-empty non-DE country, got %+v", resV6)
	}

	// IPv6 heise.de -> DE
	resV6DE := svc.Lookup(netip.MustParseAddr("2a02:2e0:3fe:1001:302::"))
	if resV6DE.CountryCode != "DE" {
		t.Errorf("2a02:2e0:3fe:1001:302:: expected DE, got %+v", resV6DE)
	}
}

func TestSecurity_GeoIPDownloadBlocksLoopbackAndMetadata(t *testing.T) {
	svc := NewService(filepath.Join(t.TempDir(), "geoip.mmdb"), "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	for _, target := range []string{
		"http://127.0.0.1:8181/api/config",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8181/api/config",
	} {
		_, err := svc.Update(ctx, target)
		if err == nil || !strings.Contains(err.Error(), "restricted address") {
			t.Fatalf("SECURITY FAILURE: GeoIP download from %s expected restricted-address block, got err=%v", target, err)
		}
	}
}
