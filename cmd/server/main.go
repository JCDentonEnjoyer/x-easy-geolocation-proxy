package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/proxy"
	"easy-geoblock-proxy/internal/security"
	"easy-geoblock-proxy/internal/stats"
	"easy-geoblock-proxy/internal/ui"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "Run container healthcheck against local UI API")
	flag.Parse()

	uiPort := envInt("UI_PORT", 8181)
	if *healthcheck {
		runHealthcheck(uiPort)
		return
	}

	httpPort := envInt("HTTP_PORT", 80)
	httpsPort := envInt("HTTPS_PORT", 443)
	dataDir := envStr("DATA_DIR", "/data")
	defaultGeoDB := envStr("DEFAULT_GEOIP_DB", "/app/default-geoip.mmdb")
	adminPassword := os.Getenv("ADMIN_PASSWORD")

	log.SetFlags(log.Ldate | log.Ltime | log.Lmsgprefix)
	log.SetPrefix("[X-EasyGeoblock] ")

	if adminPassword == "" {
		log.Printf("SECURITY WARNING: ADMIN_PASSWORD is empty - Web UI on port %d has NO authentication! Keep port %d bound to localhost/LAN/VPN only.", uiPort, uiPort)
	} else if adminPassword == "changeme" {
		log.Printf("SECURITY WARNING: ADMIN_PASSWORD is still set to default 'changeme' - change it immediately in docker-compose.yml!")
	}

	cfgPath := filepath.Join(dataDir, "config.json")
	cfgMgr, err := config.LoadOrCreate(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	geoPath := filepath.Join(dataDir, "geoip.mmdb")
	geoSvc := geoip.NewService(geoPath, defaultGeoDB)
	geoInfo := geoSvc.Info()
	if geoInfo.Loaded {
		log.Printf("GeoIP database loaded: %s (build: %s, %.2f MB)",
			geoInfo.Source, geoInfo.BuildDate, float64(geoInfo.SizeBytes)/(1024*1024))
	} else {
		log.Printf("WARNING: No GeoIP database loaded (%s) - attempting online download...", geoInfo.Error)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		if info, uerr := geoSvc.Update(ctx, cfgMgr.Get().GeoIPCustomURL); uerr == nil {
			log.Printf("GeoIP database downloaded: %s (build: %s)", info.Source, info.BuildDate)
		} else {
			log.Printf("WARNING: Automatic GeoIP download failed: %v", uerr)
		}
		cancel()
	}

	cfg := cfgMgr.Get()
	log.Printf("Startup config: enabled=%v, mode=%s, countries=%v, host_rules=%d, http_block=%s, letsencrypt=%v, upstream=%s:%d/%d",
		cfg.Enabled, cfg.Mode, cfg.Countries, len(cfg.HostRules), cfg.BlockActionHTTP, cfg.AllowLetsEncrypt,
		cfg.UpstreamHost, cfg.UpstreamHTTPPort, cfg.UpstreamHTTPSPort)

	st := stats.NewStore()
	autoBanner := security.NewAutoBanner()
	threatSvc := security.NewThreatService(dataDir)
	tInfo := threatSvc.Info()
	if tInfo.ThreatLoaded || tInfo.TorLoaded {
		log.Printf("Cached threat lists loaded: attackers=%d IPs + %d CIDRs, tor_exits=%d",
			tInfo.ThreatIPCount, tInfo.ThreatCIDRCount, tInfo.TorIPCount)
	}

	httpProxy := proxy.NewHTTPProxy(httpPort, cfgMgr, geoSvc, st)
	httpProxy.SetSecurity(autoBanner, threatSvc)
	tcpProxy := proxy.NewTCPProxy(httpsPort, cfgMgr, geoSvc, st)
	tcpProxy.SetSecurity(autoBanner, threatSvc)
	uiServer := ui.NewServer(uiPort, adminPassword, cfgMgr, geoSvc, st)
	uiServer.SetSecurity(autoBanner, threatSvc)

	// Background initial threat-list bootstrap if enabled and not yet cached
	if (cfg.BlockThreatIPs && !tInfo.ThreatLoaded) || (cfg.BlockTorExits && !tInfo.TorLoaded) {
		needThreat := cfg.BlockThreatIPs && !tInfo.ThreatLoaded
		needTor := cfg.BlockTorExits && !tInfo.TorLoaded
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if info, err := threatSvc.Update(ctx, needThreat, needTor); err != nil {
				log.Printf("[Security] Initial threat list download warning: %v", err)
			} else {
				log.Printf("[Security] Threat lists loaded: attackers=%d IPs + %d CIDRs (%s), tor_exits=%d (%s)",
					info.ThreatIPCount, info.ThreatCIDRCount, info.ThreatSource, info.TorIPCount, info.TorSource)
			}
		}()
	}

	// Background weekly GeoIP + daily Threat/Tor list auto-updater
	stopUpdater := make(chan struct{})
	go func() {
		geoTicker := time.NewTicker(7 * 24 * time.Hour)
		threatTicker := time.NewTicker(24 * time.Hour)
		defer geoTicker.Stop()
		defer threatTicker.Stop()
		for {
			select {
			case <-geoTicker.C:
				c := cfgMgr.Get()
				if !c.GeoIPAutoUpdate {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				if info, err := geoSvc.Update(ctx, c.GeoIPCustomURL); err != nil {
					log.Printf("[GeoIP] Weekly auto-update failed: %v", err)
				} else {
					log.Printf("[GeoIP] Weekly auto-update succeeded: %s (%s)", info.Source, info.BuildDate)
				}
				cancel()
			case <-threatTicker.C:
				c := cfgMgr.Get()
				if !c.ThreatAutoUpdate || (!c.BlockThreatIPs && !c.BlockTorExits) {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				if info, err := threatSvc.Update(ctx, c.BlockThreatIPs, c.BlockTorExits); err != nil {
					log.Printf("[Security] Daily threat list update warning: %v", err)
				} else {
					log.Printf("[Security] Daily threat list update succeeded: attackers=%d+%d, tor=%d",
						info.ThreatIPCount, info.ThreatCIDRCount, info.TorIPCount)
				}
				cancel()
			case <-stopUpdater:
				return
			}
		}
	}()

	errCh := make(chan error, 3)
	go func() {
		if err := httpProxy.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("HTTP proxy (port %d): %w", httpPort, err)
		}
	}()
	go func() {
		if err := tcpProxy.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("HTTPS proxy (port %d): %w", httpsPort, err)
		}
	}()
	go func() {
		if err := uiServer.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("Web UI (port %d): %w", uiPort, err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %s, shutting down...", sig)
	case err := <-errCh:
		log.Printf("Fatal error: %v", err)
	}

	close(stopUpdater)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = tcpProxy.Close()
	_ = httpProxy.Shutdown(ctx)
	_ = uiServer.Shutdown(ctx)
	log.Println("Shutdown complete.")
}

func runHealthcheck(uiPort int) {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", uiPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck status: %d\n", resp.StatusCode)
		os.Exit(1)
	}
	os.Exit(0)
}

func envStr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return fallback
	}
	return n
}
