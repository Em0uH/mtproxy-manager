package upstream

import (
	"context"
	"fmt"
	"net"
	"time"

	"mtproxy-manager/internal/config"
)

// DialResult wraps an established outbound TCP connection together with
// the bound (exit) address reported by the OS socket or SOCKS5 server.
type DialResult struct {
	Conn       net.Conn
	BoundIP    net.IP // nil or unspecified if unknown (e.g. HTTP CONNECT or xray socks5)
	BoundPort  int    // 0 if unknown
	ViaProxy   bool
	ProxyType  string
}

// HasValidBoundAddr reports whether both IP (non-unspecified) and port are known.
func (r *DialResult) HasValidBoundAddr() bool {
	return r != nil && r.BoundIP != nil && !r.BoundIP.IsUnspecified() && r.BoundPort > 0
}

// Dial connects to targetAddr ("ip:port" or "host:port") either directly or via the configured upstream proxy.
func Dial(ctx context.Context, cfg config.UpstreamConfig, targetAddr string, timeout time.Duration) (*DialResult, error) {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch cfg.Type {
	case "", config.UpstreamDirect:
		var d net.Dialer
		conn, err := d.DialContext(dialCtx, "tcp", targetAddr)
		if err != nil {
			return nil, err
		}
		res := &DialResult{Conn: conn, ViaProxy: false, ProxyType: config.UpstreamDirect}
		if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			res.BoundIP = ta.IP
			res.BoundPort = ta.Port
		}
		return res, nil
	case config.UpstreamSOCKS5:
		return DialSOCKS5(dialCtx, cfg, targetAddr)
	case config.UpstreamHTTP:
		return DialHTTPConnect(dialCtx, cfg, targetAddr)
	default:
		return nil, fmt.Errorf("unsupported upstream type: %s", cfg.Type)
	}
}
