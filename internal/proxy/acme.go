package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	acmeHTTPPrefix         = "/.well-known/acme-challenge/"
	acmeALPNProto          = "acme-tls/1"
	maxPeekBytes           = 16384 + 5 // Full RFC 8446 TLS record + header (handles PQ ClientHellos & normal padding)
	maxTLSHandshakeRecords = 16        // Cap multi-record TLS fragmentation reassembly against CPU/tiny-record abuse
	maxSNILength           = 253
)

var peekBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxPeekBytes)
		return &b
	},
}

// IsACMEHTTPChallenge strictly verifies whether an HTTP request is a valid
// Let's Encrypt HTTP-01 challenge (RFC 8555 Section 8.3).
// It blocks missing Host, path traversal, percent-encoding, query strings,
// request bodies, Expect headers, HTTP upgrades (WebSocket/h2c), and non-GET/HEAD methods.
func IsACMEHTTPChallenge(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.TrimSpace(r.Host) == "" {
		return false
	}

	// RFC 8555 HTTP-01 challenges never carry query strings, request bodies, Expect, or protocol upgrades
	if r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	if r.Header.Get("Expect") != "" {
		return false
	}
	if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return false
	}

	// Reject any encoded or raw traversal tricks in RequestURI / RawPath
	if r.RequestURI != "" && r.RequestURI != r.URL.Path {
		return false
	}
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		return false
	}
	rawCheck := strings.ToLower(r.RequestURI)
	if strings.Contains(rawCheck, "..") || strings.Contains(rawCheck, "%") ||
		strings.Contains(rawCheck, "\\") || strings.Contains(rawCheck, "//") {
		return false
	}

	p := r.URL.Path
	if !strings.HasPrefix(p, acmeHTTPPrefix) {
		return false
	}
	token := strings.TrimPrefix(p, acmeHTTPPrefix)
	if len(token) == 0 || len(token) > 256 {
		return false
	}

	// RFC 8555: ACME token uses strictly base64url characters [A-Za-z0-9_-]
	for i := 0; i < len(token); i++ {
		c := token[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// ClientHelloInfo holds metadata extracted from a TLS ClientHello without decrypting TLS.
type ClientHelloInfo struct {
	SNI       string
	ALPN      []string
	IsACMETLS bool
	IsTLS     bool
	Complete  bool // True only when a complete, structurally valid ClientHello was parsed within maxPeekBytes
	Truncated bool // True when a TLS handshake record timed out, exceeded maxPeekBytes, or was split across too many records
}

// PeekClientHello reads and reassembles a complete TLS ClientHello (including TCP-fragmented
// and multi-record TLS Handshakes, capped at maxPeekBytes) from conn within timeout.
// It always returns an owned copy of every exact raw byte read so nothing is lost on replay.
func PeekClientHello(conn net.Conn, timeout time.Duration) ([]byte, ClientHelloInfo) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	bufPtr := peekBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer peekBufPool.Put(bufPtr)

	rawLen := 0
	var hsPayload []byte
	truncated := false

	for recCount := 0; recCount < maxTLSHandshakeRecords; recCount++ {
		if rawLen+5 > maxPeekBytes {
			truncated = true
			break
		}

		hdrStart := rawLen
		n, err := io.ReadFull(conn, buf[rawLen:rawLen+5])
		rawLen += n
		if err != nil {
			if rawLen > 0 && buf[0] == 0x16 {
				truncated = true
			}
			break
		}

		hdr := buf[hdrStart : hdrStart+5]
		// ContentType: Handshake (0x16) and TLS major version 0x03
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			if len(hsPayload) > 0 {
				truncated = true
			}
			break
		}

		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > 16384 {
			truncated = true
			break
		}

		remaining := maxPeekBytes - rawLen
		toRead := recLen
		if toRead > remaining {
			toRead = remaining
			truncated = true
		}

		payloadStart := rawLen
		n, err = io.ReadFull(conn, buf[rawLen:rawLen+toRead])
		rawLen += n
		hsPayload = append(hsPayload, buf[payloadStart:payloadStart+n]...)
		if err != nil || truncated {
			truncated = true
			break
		}

		if len(hsPayload) >= 4 {
			if hsPayload[0] != 0x01 {
				// Valid TLS handshake record, but not ClientHello
				break
			}
			hsLen := int(hsPayload[1])<<16 | int(hsPayload[2])<<8 | int(hsPayload[3])
			if hsLen == 0 || hsLen > maxPeekBytes {
				truncated = true
				break
			}
			if len(hsPayload) >= 4+hsLen {
				// Reassembled complete ClientHello handshake message
				break
			}
		}

		if recCount == maxTLSHandshakeRecords-1 {
			truncated = true
		}
	}

	if rawLen == 0 {
		return nil, ClientHelloInfo{}
	}

	peeked := make([]byte, rawLen)
	copy(peeked, buf[:rawLen])

	if len(hsPayload) == 0 {
		return peeked, ClientHelloInfo{Truncated: truncated}
	}

	info := parseClientHelloHandshake(hsPayload)
	if truncated {
		info.Truncated = true
		info.Complete = false
	}
	return peeked, info
}

// ParseTLSClientHello inspects one or more raw TLS Handshake records containing a ClientHello
// and extracts SNI and ALPN. Per RFC 8737, IsACMETLS is only true when SNI is valid and
// ALPN advertises ONLY "acme-tls/1" (prevents multi-ALPN smuggling).
func ParseTLSClientHello(data []byte) ClientHelloInfo {
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ClientHelloInfo{}
	}

	var hsPayload []byte
	pos := 0
	truncated := false
	for recCount := 0; recCount < maxTLSHandshakeRecords && pos+5 <= len(data); recCount++ {
		if data[pos] != 0x16 || data[pos+1] != 0x03 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		pos += 5
		if recLen == 0 || recLen > 16384 {
			truncated = true
			break
		}
		if pos+recLen > len(data) {
			hsPayload = append(hsPayload, data[pos:]...)
			truncated = true
			break
		}
		hsPayload = append(hsPayload, data[pos:pos+recLen]...)
		pos += recLen

		if len(hsPayload) >= 4 {
			if hsPayload[0] != 0x01 {
				break
			}
			hsLen := int(hsPayload[1])<<16 | int(hsPayload[2])<<8 | int(hsPayload[3])
			if len(hsPayload) >= 4+hsLen {
				break
			}
		}
	}

	info := parseClientHelloHandshake(hsPayload)
	if truncated {
		info.Truncated = true
		info.Complete = false
	}
	return info
}

func parseClientHelloHandshake(payload []byte) ClientHelloInfo {
	var info ClientHelloInfo

	// Minimum handshake header (4) + version (2) + random (32) + sidLen (1)
	if len(payload) < 4+2+32+1 {
		return info
	}

	// HandshakeType: ClientHello (1 / 0x01)
	if payload[0] != 0x01 {
		return info
	}
	info.IsTLS = true

	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	body := payload[4:]
	completeBody := len(body) >= hsLen
	if len(body) > hsLen {
		body = body[:hsLen]
	}

	// Skip client_version (2) + random (32)
	pos := 34
	if pos >= len(body) {
		return info
	}

	// Skip session_id
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return info
	}

	// Skip cipher_suites
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(body) {
		return info
	}

	// Skip compression_methods
	cmLen := int(body[pos])
	pos += 1 + cmLen
	if pos == len(body) {
		// Valid TLS ClientHello with zero extensions (no SNI)
		info.Complete = completeBody
		return info
	}
	if pos+2 > len(body) {
		return info
	}

	// Extensions length
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extTotalLen
	extComplete := end <= len(body)
	if end > len(body) {
		end = len(body)
	}

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			extComplete = false
			break
		}
		extData := body[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000: // server_name (SNI)
			if sni := parseSNIExtension(extData); sni != "" {
				info.SNI = sni
			}
		case 0x0010: // application_layer_protocol_negotiation (ALPN)
			protocols := parseALPNExtension(extData)
			if len(protocols) > 0 {
				info.ALPN = protocols
			}
		}
	}

	info.Complete = completeBody && extComplete

	// RFC 8737 strict TLS-ALPN-01 check: must be complete, have valid SNI, and advertise ONLY "acme-tls/1"
	if info.Complete && info.SNI != "" && len(info.ALPN) == 1 && info.ALPN[0] == acmeALPNProto {
		info.IsACMETLS = true
	}

	return info
}

func parseSNIExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	pos := 2
	end := pos + listLen
	if end > len(data) {
		end = len(data)
	}
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			break
		}
		if nameType == 0x00 { // host_name
			raw := string(data[pos : pos+nameLen])
			if isValidDNSName(raw) {
				return strings.ToLower(strings.TrimSuffix(raw, "."))
			}
			return ""
		}
		pos += nameLen
	}
	return ""
}

// isValidDNSName validates an RFC 6066 SNI hostname (no control chars, slashes, spaces, or empty labels).
func isValidDNSName(s string) bool {
	if len(s) == 0 || len(s) > maxSNILength {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func parseALPNExtension(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	pos := 2
	end := pos + listLen
	if end > len(data) {
		end = len(data)
	}
	var out []string
	for pos < end && len(out) < 16 {
		pLen := int(data[pos])
		pos++
		if pLen == 0 || pos+pLen > end {
			break
		}
		out = append(out, string(data[pos:pos+pLen]))
		pos += pLen
	}
	return out
}
