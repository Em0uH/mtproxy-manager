package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"mtproxy-manager/internal/config"
)

// DialSOCKS5 connects to targetAddr through a SOCKS5 server (RFC 1928 + RFC 1929).
// It preserves BND.ADDR and BND.PORT from the server reply for Telegram MiddleProxy compatibility.
func DialSOCKS5(ctx context.Context, cfg config.UpstreamConfig, targetAddr string) (*DialResult, error) {
	proxyAddr := cfg.Address()
	if proxyAddr == "" {
		return nil, errors.New("invalid SOCKS5 address")
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 %s failed: %w", proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()

	// Greeting: VER=5, NMETHODS, METHODS
	useAuth := cfg.Username != "" || cfg.Password != ""
	if useAuth {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting write failed: %w", err)
	}

	methodResp := make([]byte, 2)
	if _, err = io.ReadFull(conn, methodResp); err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting read failed: %w", err)
	}
	if methodResp[0] != 0x05 {
		err = fmt.Errorf("unexpected SOCKS version: %d", methodResp[0])
		return nil, err
	}

	switch methodResp[1] {
	case 0x00:
		// No auth
	case 0x02:
		if !useAuth {
			err = errors.New("SOCKS5 server requires username/password authentication")
			return nil, err
		}
		if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
			err = errors.New("SOCKS5 credentials exceed 255 bytes")
			return nil, err
		}
		authReq := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		authReq = append(authReq, 0x01, byte(len(cfg.Username)))
		authReq = append(authReq, cfg.Username...)
		authReq = append(authReq, byte(len(cfg.Password)))
		authReq = append(authReq, cfg.Password...)
		if _, err = conn.Write(authReq); err != nil {
			return nil, fmt.Errorf("SOCKS5 auth write failed: %w", err)
		}
		authResp := make([]byte, 2)
		if _, err = io.ReadFull(conn, authResp); err != nil {
			return nil, fmt.Errorf("SOCKS5 auth read failed: %w", err)
		}
		if authResp[1] != 0x00 {
			err = errors.New("SOCKS5 authentication rejected")
			return nil, err
		}
	case 0xFF:
		err = errors.New("SOCKS5 server rejected all authentication methods")
		return nil, err
	default:
		err = fmt.Errorf("unsupported SOCKS5 auth method: 0x%02x", methodResp[1])
		return nil, err
	}

	// CONNECT request
	req := make([]byte, 0, 262)
	req = append(req, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			err = errors.New("target hostname too long for SOCKS5")
			return nil, err
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port))
	req = append(req, portBuf...)

	if _, err = conn.Write(req); err != nil {
		return nil, fmt.Errorf("SOCKS5 connect write failed: %w", err)
	}

	hdr := make([]byte, 4)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		return nil, fmt.Errorf("SOCKS5 connect reply read failed: %w", err)
	}
	if hdr[0] != 0x05 {
		err = fmt.Errorf("unexpected SOCKS5 reply version: %d", hdr[0])
		return nil, err
	}
	if hdr[1] != 0x00 {
		err = fmt.Errorf("SOCKS5 connect failed: %s (0x%02x)", socks5ReplyText(hdr[1]), hdr[1])
		return nil, err
	}

	var bndIP net.IP
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err = io.ReadFull(conn, b); err != nil {
			return nil, fmt.Errorf("SOCKS5 read BND IPv4 failed: %w", err)
		}
		bndIP = net.IP(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err = io.ReadFull(conn, b); err != nil {
			return nil, fmt.Errorf("SOCKS5 read BND IPv6 failed: %w", err)
		}
		bndIP = net.IP(b)
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err = io.ReadFull(conn, lenBuf); err != nil {
			return nil, fmt.Errorf("SOCKS5 read BND domain length failed: %w", err)
		}
		dom := make([]byte, lenBuf[0])
		if _, err = io.ReadFull(conn, dom); err != nil {
			return nil, fmt.Errorf("SOCKS5 read BND domain failed: %w", err)
		}
		bndIP = net.ParseIP(string(dom))
	default:
		err = fmt.Errorf("unknown SOCKS5 address type: 0x%02x", hdr[3])
		return nil, err
	}

	bndPortBuf := make([]byte, 2)
	if _, err = io.ReadFull(conn, bndPortBuf); err != nil {
		return nil, fmt.Errorf("SOCKS5 read BND port failed: %w", err)
	}
	bndPort := int(binary.BigEndian.Uint16(bndPortBuf))

	_ = conn.SetDeadline(time.Time{})
	return &DialResult{
		Conn:      conn,
		BoundIP:   bndIP,
		BoundPort: bndPort,
		ViaProxy:  true,
		ProxyType: config.UpstreamSOCKS5,
	}, nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
