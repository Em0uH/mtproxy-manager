package upstream

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"mtproxy-manager/internal/config"
)

// TestResult summarizes upstream proxy connectivity and MiddleProxy compatibility.
type TestResult struct {
	OK                    bool   `json:"ok"`
	Target                string `json:"target"`
	LatencyMs             int64  `json:"latency_ms"`
	BoundAddr             string `json:"bound_addr,omitempty"`
	MiddleProxyCompatible bool   `json:"middle_proxy_compatible"`
	Warning               string `json:"warning,omitempty"`
	Error                 string `json:"error,omitempty"`
}

// Probe tests dialing a Telegram DC through the specified upstream configuration.
func Probe(ctx context.Context, cfg config.UpstreamConfig, target string) TestResult {
	if target == "" {
		target = "149.154.167.50:443" // Telegram DC2
	}
	start := time.Now()
	res, err := Dial(ctx, cfg, target, 8*time.Second)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return TestResult{
			OK:        false,
			Target:    target,
			LatencyMs: elapsed,
			Error:     err.Error(),
		}
	}
	defer res.Conn.Close()

	out := TestResult{
		OK:        true,
		Target:    target,
		LatencyMs: elapsed,
	}

	if res.HasValidBoundAddr() {
		out.BoundAddr = fmt.Sprintf("%s:%d", res.BoundIP.String(), res.BoundPort)
		out.MiddleProxyCompatible = true
	} else if cfg.Type == config.UpstreamDirect {
		out.MiddleProxyCompatible = true
		if res.BoundPort > 0 {
			out.BoundAddr = fmt.Sprintf("%s:%d", res.BoundIP.String(), res.BoundPort)
		}
	} else if cfg.Type == config.UpstreamSOCKS5 {
		out.BoundAddr = fmt.Sprintf("%v:%d", res.BoundIP, res.BoundPort)
		out.MiddleProxyCompatible = false
		out.Warning = "SOCKS5 returned an unspecified BND.ADDR/BND.PORT (common with xray-core). Direct DC mode works, but Sponsor Channel / MiddleProxy requires a SOCKS5 server returning real bound addresses (e.g. danted/3proxy)."
	} else if cfg.Type == config.UpstreamHTTP {
		out.MiddleProxyCompatible = false
		out.Warning = "HTTP CONNECT does not report outbound BND.ADDR/BND.PORT. Direct DC mode works fully, while Sponsor Channel / MiddleProxy requires direct exit or a compatible SOCKS5 proxy."
	}

	return out
}

// NewHTTPClient creates an *http.Client that routes requests through the given upstream proxy.
func NewHTTPClient(cfg config.UpstreamConfig, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			res, err := Dial(ctx, cfg, addr, timeout)
			if err != nil {
				return nil, err
			}
			return res.Conn, nil
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
