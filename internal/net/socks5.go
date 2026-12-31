package p2pnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// DialSOCKS5 connects to targetHost:targetPort through an RFC 1928 SOCKS5 proxy
// (e.g. Tor / Arti on 127.0.0.1:9050) using ATYP=0x03 (domain name) so .onion
// addresses and hostnames never trigger local DNS lookups.
func DialSOCKS5(proxyAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	if len(targetHost) == 0 || len(targetHost) > 255 {
		return nil, errors.New("invalid SOCKS5 target hostname length")
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", proxyAddr, err)
	}

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %x", resp)
	}

	// 2. CONNECT request with ATYP=0x03 (domain)
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, []byte(targetHost)...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], targetPort)
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if replyHdr[0] != 0x05 || replyHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: status 0x%02x", replyHdr[1])
	}

	// Drain BND.ADDR + BND.PORT
	var skipLen int
	switch replyHdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skipLen = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unknown ATYP 0x%02x", replyHdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return conn, nil
}

// SendTCPPacket sends a framed WirePacket over plain TCP or Tor SOCKS5.
func SendTCPPacket(endpoint string, pkt *WirePacket, cfg PrivacyTransportConfig) error {
	ApplyTimingJitter(cfg.JitterMinMs, cfg.JitterMaxMs)

	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid TCP endpoint %q: %w", endpoint, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	var conn net.Conn
	if cfg.TorEnabled {
		conn, err = DialSOCKS5(cfg.TorSOCKS5Addr, host, uint16(portNum))
	} else {
		conn, err = net.DialTimeout("tcp", endpoint, 10*time.Second)
	}
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	return WriteFramedPacket(conn, pkt)
}
