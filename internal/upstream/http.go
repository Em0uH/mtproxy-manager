package upstream

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"mtproxy-manager/internal/config"
)

// DialHTTPConnect tunnels a TCP connection to targetAddr using an HTTP CONNECT proxy
// with optional Basic authentication.
func DialHTTPConnect(ctx context.Context, cfg config.UpstreamConfig, targetAddr string) (*DialResult, error) {
	proxyAddr := cfg.Address()
	if proxyAddr == "" {
		return nil, errors.New("invalid HTTP proxy address")
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect HTTP proxy %s failed: %w", proxyAddr, err)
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

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: mtproxy-mgr/1.0\r\nProxy-Connection: Keep-Alive\r\n", targetAddr, targetAddr)
	if cfg.Username != "" || cfg.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		req += "Proxy-Authorization: Basic " + token + "\r\n"
	}
	req += "\r\n"

	if _, err = conn.Write([]byte(req)); err != nil {
		return nil, fmt.Errorf("HTTP CONNECT write failed: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("HTTP CONNECT read response failed: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("HTTP CONNECT failed with status %s", resp.Status)
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return &DialResult{
		Conn:      &bufferedConn{Conn: conn, r: br},
		ViaProxy:  true,
		ProxyType: config.UpstreamHTTP,
	}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
