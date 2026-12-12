package proxy

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"easy-geoblock-proxy/internal/config"
	"easy-geoblock-proxy/internal/geoip"
	"easy-geoblock-proxy/internal/security"
	"easy-geoblock-proxy/internal/stats"
)

const (
	defaultMaxTCPConns     = 4096
	defaultMaxPeekConns    = 512
	tcpIdleTimeout         = 10 * time.Minute
	tcpCopyBufSize         = 32 * 1024
)

// TCPProxy handles incoming HTTPS (Port 443) connections via Layer 4 TCP/TLS passthrough.
// Upstream retains full TLS termination and certificates; GeoIP + SNI host-rule filtering occurs before forwarding.
type TCPProxy struct {
	cfgMgr   *config.Manager
	geo      *geoip.Service
	stats    *stats.Store
	banner   *security.AutoBanner
	threats  *security.ThreatService
	port     int
	connSem  chan struct{}
	peekSem  chan struct{}

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// SetSecurity attaches optional Auto-Ban and Threat/Tor list services to the HTTPS/TCP proxy.
func (p *TCPProxy) SetSecurity(banner *security.AutoBanner, threats *security.ThreatService) {
	p.banner = banner
	p.threats = threats
}

// NewTCPProxy constructs a Layer 4 TCP/TLS passthrough proxy on listenPort with concurrency limits.
func NewTCPProxy(listenPort int, cfgMgr *config.Manager, geo *geoip.Service, st *stats.Store) *TCPProxy {
	return &TCPProxy{
		cfgMgr:  cfgMgr,
		geo:     geo,
		stats:   st,
		port:    listenPort,
		connSem: make(chan struct{}, defaultMaxTCPConns),
		peekSem: make(chan struct{}, defaultMaxPeekConns),
	}
}

// ListenAndServe starts listening on the configured TCP port.
func (p *TCPProxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p.port))
	if err != nil {
		return err
	}
	log.Printf("[HTTPS/TCP] Geo-Proxy (TLS passthrough) listening on port %d (max concurrent conns: %d)", p.port, cap(p.connSem))
	return p.Serve(ln)
}

// Serve accepts connections from ln until closed.
func (p *TCPProxy) Serve(ln net.Listener) error {
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			isClosed := p.closed
			p.mu.Unlock()
			if isClosed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[HTTPS/TCP] Accept error: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}

		// Non-blocking concurrency cap prevents goroutine/FD exhaustion under connection floods
		select {
		case p.connSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-p.connSem }()
				p.handleConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

// Close stops accepting new connections.
func (p *TCPProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	ln := p.listener
	p.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (p *TCPProxy) boundedPeek(conn net.Conn, timeout time.Duration) ([]byte, ClientHelloInfo, bool) {
	select {
	case p.peekSem <- struct{}{}:
		defer func() { <-p.peekSem }()
		peeked, hello := PeekClientHello(conn, timeout)
		return peeked, hello, true
	default:
		// Peek budget saturated (e.g. Slowloris flood): fail closed without blocking
		return nil, ClientHelloInfo{}, false
	}
}

func (p *TCPProxy) handleConn(clientConn net.Conn) {
	p.stats.IncActive()
	defer p.stats.DecActive()
	defer clientConn.Close()

	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	rules := p.cfgMgr.Rules()
	clientAddr := parseRemoteAddr(clientConn.RemoteAddr())
	lookup := p.geo.Lookup(clientAddr)
	exempt := rules.IsExemptFromExtraSecurity(clientAddr)
	abCfg := autoBanConfigFrom(rules.Config)

	// 1. Pre-peek Additional Security checks (instant drop before reading TLS bytes)
	if rules.Config.Enabled && !exempt {
		if p.banner != nil && abCfg.Enabled {
			if banned, _ := p.banner.IsBanned(clientAddr); banned {
				p.recordTCPBlock(clientAddr, lookup.CountryCode, "", "auto_banned", "")
				return
			}
			if abCfg.Burst && p.banner.RecordConnection(clientAddr, lookup.CountryCode, abCfg) {
				p.recordTCPBlock(clientAddr, lookup.CountryCode, "", "auto_ban_burst", "")
				return
			}
		}
		if p.threats != nil && rules.Config.BlockThreatIPs && p.threats.IsThreatIP(clientAddr) {
			p.recordTCPBlock(clientAddr, lookup.CountryCode, "", "threat_ip_blocked", "")
			return
		}
		if p.threats != nil && rules.Config.BlockTorExits && p.threats.IsTorExit(clientAddr) {
			p.recordTCPBlock(clientAddr, lookup.CountryCode, "", "tor_exit_blocked", "")
			return
		}
	}

	var peeked []byte
	var hello ClientHelloInfo
	var peekedAlready bool
	var peekOK bool

	// When per-host rules or Direct-IP blocking are active, inspect and reassemble the TLS ClientHello SNI before deciding.
	needSNIPeek := rules.HasActiveHostRules() || (rules.Config.Enabled && rules.Config.BlockDirectIP && !exempt)
	if needSNIPeek {
		peeked, hello, peekOK = p.boundedPeek(clientConn, 2000*time.Millisecond)
		peekedAlready = peekOK
	}

	// 2. Direct-IP Access Blocking on Port 443: drop missing SNI, incomplete/non-TLS, or literal IP SNI
	if rules.Config.Enabled && rules.Config.BlockDirectIP && !exempt {
		if !peekOK || !hello.Complete || config.IsLiteralIPHost(hello.SNI) {
			p.recordTCPBlock(clientAddr, lookup.CountryCode, hello.SNI, "direct_ip_blocked", "")
			return
		}
	}

	// 3. Fail-closed guard: when any active host rule would block this client, require a complete
	// TLS ClientHello with a valid SNI hostname so attackers cannot evade host rules via
	// TCP/TLS fragmentation, oversized padding, peek-budget saturation, or SNI-less connections.
	if rules.HasActiveHostRules() && rules.AnyHostRuleWouldBlock(clientAddr, lookup.CountryCode) {
		if !peekOK || !hello.Complete || hello.SNI == "" {
			p.recordTCPBlock(clientAddr, lookup.CountryCode, hello.SNI, "sni_required_blocked", "")
			return
		}
	}

	decision := rules.EvaluateForHost(clientAddr, lookup.CountryCode, hello.SNI)

	if !decision.Allowed {
		// If TLS-ALPN-01 Let's Encrypt bypass is explicitly enabled, peek ClientHello if not already peeked
		if rules.Config.AllowLetsEncrypt && rules.Config.AllowLetsEncryptTLS {
			if !peekedAlready {
				peeked, hello, peekOK = p.boundedPeek(clientConn, 2000*time.Millisecond)
				peekedAlready = peekOK
			}
			if peekOK && hello.IsACMETLS {
				p.stats.Record(stats.LogEntry{
					Protocol:    "HTTPS",
					Port:        p.port,
					ClientIP:    clientAddr.String(),
					CountryCode: lookup.CountryCode,
					Host:        hello.SNI,
					Action:      "bypass_acme",
					Reason:      "letsencrypt_tls_alpn",
				})
				p.pipeToUpstream(clientConn, peeked, rules.Config)
				return
			}
		}

		p.stats.Record(stats.LogEntry{
			Protocol:    "HTTPS",
			Port:        p.port,
			ClientIP:    clientAddr.String(),
			CountryCode: lookup.CountryCode,
			Host:        hello.SNI,
			Action:      "blocked",
			Reason:      decision.Reason,
			MatchedHost: decision.MatchedHost,
		})
		return
	}

	// Allowed: briefly peek ClientHello to capture SNI hostname for the live log if not already peeked.
	if !peekedAlready {
		peeked, hello, _ = p.boundedPeek(clientConn, 500*time.Millisecond)
	}

	p.stats.Record(stats.LogEntry{
		Protocol:    "HTTPS",
		Port:        p.port,
		ClientIP:    clientAddr.String(),
		CountryCode: lookup.CountryCode,
		Host:        hello.SNI,
		Action:      "allowed",
		Reason:      decision.Reason,
		MatchedHost: decision.MatchedHost,
	})

	p.pipeToUpstream(clientConn, peeked, rules.Config)
}

func (p *TCPProxy) recordTCPBlock(clientAddr netip.Addr, cc, sni, reason, matchedHost string) {
	p.stats.Record(stats.LogEntry{
		Protocol:    "HTTPS",
		Port:        p.port,
		ClientIP:    clientAddr.String(),
		CountryCode: cc,
		Host:        sni,
		Action:      "blocked",
		Reason:      reason,
		MatchedHost: matchedHost,
	})
}

func (p *TCPProxy) pipeToUpstream(clientConn net.Conn, peeked []byte, cfg config.Config) {
	upstreamAddr := net.JoinHostPort(cfg.UpstreamHost, strconv.Itoa(cfg.UpstreamHTTPSPort))
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	upstreamConn, err := dialer.Dial("tcp", upstreamAddr)
	if err != nil {
		log.Printf("[HTTPS/TCP] Upstream unreachable (%s): %v", upstreamAddr, err)
		return
	}
	defer upstreamConn.Close()

	if tc, ok := upstreamConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// Optionally prepend PROXY Protocol header (v1 or v2) for Nginx real-IP support
	if cfg.ProxyProtocolHTTPS != "" && cfg.ProxyProtocolHTTPS != config.ProxyProtoOff {
		_ = upstreamConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := WriteProxyHeader(upstreamConn, cfg.ProxyProtocolHTTPS, clientConn.RemoteAddr(), clientConn.LocalAddr()); err != nil {
			log.Printf("[HTTPS/TCP] PROXY Protocol write error (%s): %v", upstreamAddr, err)
			return
		}
		_ = upstreamConn.SetWriteDeadline(time.Time{})
	}

	// Replay any bytes peeked during ClientHello inspection
	if len(peeked) > 0 {
		_ = upstreamConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := upstreamConn.Write(peeked); err != nil {
			return
		}
		_ = upstreamConn.SetWriteDeadline(time.Time{})
	}

	// Bidirectional copy with idle timeout and clean half-close
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		copyWithIdleTimeout(dst, src, tcpIdleTimeout)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	go copyDir(upstreamConn, clientConn)
	go copyDir(clientConn, upstreamConn)
	wg.Wait()
}

// copyWithIdleTimeout streams from src to dst while refreshing deadlines on activity,
// ensuring dead half-open sockets cannot leak goroutines indefinitely.
func copyWithIdleTimeout(dst, src net.Conn, idle time.Duration) {
	buf := make([]byte, tcpCopyBufSize)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		nr, rerr := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			nw, werr := dst.Write(buf[:nr])
			if werr != nil || nw != nr {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func parseRemoteAddr(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	if tcp, ok := a.(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		host = a.String()
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// limitListener bounds simultaneous active TCP connections on a net.Listener.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

type limitListenerConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitListenerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func newLimitListener(ln net.Listener, max int) net.Listener {
	return &limitListener{
		Listener: ln,
		sem:      make(chan struct{}, max),
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitListenerConn{
				Conn:    c,
				release: func() { <-l.sem },
			}, nil
		default:
			_ = c.Close()
		}
	}
}
