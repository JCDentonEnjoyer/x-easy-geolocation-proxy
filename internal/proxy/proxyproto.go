package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"

	"easy-geoblock-proxy/internal/config"
)

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// WriteProxyHeader writes a PROXY Protocol v1 or v2 header to w.
// When version is "off" or empty, it is a no-op.
func WriteProxyHeader(w io.Writer, version string, srcAddr, dstAddr net.Addr) error {
	if version == "" || version == config.ProxyProtoOff {
		return nil
	}

	srcAP, ok1 := addrToAddrPort(srcAddr)
	dstAP, ok2 := addrToAddrPort(dstAddr)
	if !ok1 || !ok2 {
		if version == config.ProxyProtoV1 {
			_, err := io.WriteString(w, "PROXY UNKNOWN\r\n")
			return err
		}
		// v2 LOCAL/UNSPEC
		hdr := append(append([]byte{}, proxyV2Sig...), 0x20, 0x00, 0x00, 0x00)
		_, err := w.Write(hdr)
		return err
	}

	srcIP := srcAP.Addr().Unmap()
	dstIP := dstAP.Addr().Unmap()

	// Ensure matching address families (e.g. client IPv4 on dual-stack IPv6 listener)
	if srcIP.Is4() && dstIP.Is6() {
		dstIP = netip.AddrFrom4([4]byte{0, 0, 0, 0})
	} else if srcIP.Is6() && dstIP.Is4() {
		dstIP = netip.IPv6Unspecified()
	}

	switch version {
	case config.ProxyProtoV1:
		proto := "TCP4"
		if srcIP.Is6() {
			proto = "TCP6"
		}
		line := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", proto, srcIP.String(), dstIP.String(), srcAP.Port(), dstAP.Port())
		_, err := io.WriteString(w, line)
		return err

	case config.ProxyProtoV2:
		if srcIP.Is4() {
			buf := make([]byte, 0, 16+12)
			buf = append(buf, proxyV2Sig...)
			buf = append(buf, 0x21) // Version 2, Command PROXY
			buf = append(buf, 0x11) // AF_INET, STREAM (TCP)
			buf = binary.BigEndian.AppendUint16(buf, 12)
			s4 := srcIP.As4()
			d4 := dstIP.As4()
			buf = append(buf, s4[:]...)
			buf = append(buf, d4[:]...)
			buf = binary.BigEndian.AppendUint16(buf, srcAP.Port())
			buf = binary.BigEndian.AppendUint16(buf, dstAP.Port())
			_, err := w.Write(buf)
			return err
		}

		buf := make([]byte, 0, 16+36)
		buf = append(buf, proxyV2Sig...)
		buf = append(buf, 0x21) // Version 2, Command PROXY
		buf = append(buf, 0x21) // AF_INET6, STREAM (TCP)
		buf = binary.BigEndian.AppendUint16(buf, 36)
		s16 := srcIP.As16()
		d16 := dstIP.As16()
		buf = append(buf, s16[:]...)
		buf = append(buf, d16[:]...)
		buf = binary.BigEndian.AppendUint16(buf, srcAP.Port())
		buf = binary.BigEndian.AppendUint16(buf, dstAP.Port())
		_, err := w.Write(buf)
		return err
	}

	return nil
}

func addrToAddrPort(a net.Addr) (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	if tcp, ok := a.(*net.TCPAddr); ok {
		return tcp.AddrPort(), true
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return ap, true
}
