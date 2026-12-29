package mtproto

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/limiter"
	"mtproxy-manager/internal/logger"
	"mtproxy-manager/internal/store"
	"mtproxy-manager/internal/upstream"
)

// ProxyStatus is the live runtime view returned by the API.
type ProxyStatus struct {
	ID            string  `json:"id"`
	Status        string  `json:"status"` // running, stopped, quota_exceeded, expired, error
	Error         string  `json:"error,omitempty"`
	ActiveConns   int64   `json:"active_conns"`
	TotalConns    int64   `json:"total_conns"`
	UploadBytes   int64   `json:"upload_bytes"`
	DownloadBytes int64   `json:"download_bytes"`
	UpBps         float64 `json:"up_bps"`
	DownBps       float64 `json:"down_bps"`
	FullSecret    string  `json:"full_secret"`
	TGLink        string  `json:"tg_link"`
	WebLink       string  `json:"web_link"`
	EffectiveMode string  `json:"effective_mode"`
	Warning       string  `json:"warning,omitempty"`
}

// Engine manages all MTProto proxy listeners concurrently with live hot-reload.
type Engine struct {
	store    *store.Store
	tgConfig *TGConfigManager
	log      *logger.RingLogger
	replay   *ReplayCache

	mu        sync.RWMutex
	instances map[string]*proxyInstance
	nextExtID atomic.Int64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

type proxyInstance struct {
	mu       sync.RWMutex
	cfg      config.Proxy
	secret   [16]byte
	adTag    []byte
	meter    *limiter.Meter
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	status   string
	lastErr  string
	warning  string
}

func NewEngine(st *store.Store, tgCfg *TGConfigManager, lg *logger.RingLogger) *Engine {
	e := &Engine{
		store:     st,
		tgConfig:  tgCfg,
		log:       lg,
		replay:    NewReplayCache(5 * time.Minute),
		instances: make(map[string]*proxyInstance),
		stopCh:    make(chan struct{}),
	}
	e.nextExtID.Store(time.Now().UnixNano())
	return e
}

// Start launches all enabled proxies and background maintenance loops.
func (e *Engine) Start() {
	for _, p := range e.store.ListProxies() {
		if err := e.ApplyProxy(p); err != nil {
			e.log.Error("engine", "failed to start proxy %s (%s): %v", p.Name, p.ID, err)
		}
	}

	// Background traffic persistence & quota/expiry enforcement loop
	e.wg.Add(1)
	go e.maintenanceLoop()

	// Background Telegram config auto-refresh loop
	e.wg.Add(1)
	go e.tgConfigLoop()
}

// Stop gracefully shuts down all listeners and saves final traffic counters.
func (e *Engine) Stop() {
	close(e.stopCh)
	e.mu.Lock()
	for id, inst := range e.instances {
		e.stopInstanceLocked(inst)
		delete(e.instances, id)
	}
	e.mu.Unlock()
	e.persistTraffic()
	e.wg.Wait()
}

func (e *Engine) maintenanceLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	persistCounter := 0
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			now := time.Now().UTC()
			e.mu.RLock()
			for _, inst := range e.instances {
				inst.meter.Sample()
				inst.mu.Lock()
				if inst.status == config.StatusRunning {
					if inst.meter.QuotaExceeded() {
						e.log.Warn("quota", "proxy %s reached traffic quota — pausing", inst.cfg.Name)
						inst.status = config.StatusQuotaExceeded
						if inst.listener != nil {
							_ = inst.listener.Close()
							inst.listener = nil
						}
						if inst.cancel != nil {
							inst.cancel()
						}
					} else if inst.cfg.IsExpired(now) {
						e.log.Warn("expiry", "proxy %s expired — pausing", inst.cfg.Name)
						inst.status = config.StatusExpired
						if inst.listener != nil {
							_ = inst.listener.Close()
							inst.listener = nil
						}
						if inst.cancel != nil {
							inst.cancel()
						}
					}
				}
				inst.mu.Unlock()
			}
			e.mu.RUnlock()

			persistCounter++
			if persistCounter >= 5 { // Save every ~10 seconds
				persistCounter = 0
				e.persistTraffic()
			}
		}
	}
}

func (e *Engine) tgConfigLoop() {
	defer e.wg.Done()
	// Attempt initial fetch asynchronously if any proxy wants middle-proxy or cache is missing
	settings := e.store.GetSettings()
	if settings.AutoRefreshConfig && !e.tgConfig.Status().HasSecret {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if err := e.tgConfig.Refresh(ctx, settings); err != nil {
			e.log.Warn("tgconfig", "initial Telegram proxy config fetch failed: %v", err)
		} else {
			e.log.Info("tgconfig", "fetched Telegram proxy-secret and proxy-multi.conf")
		}
		cancel()
	}

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			st := e.store.GetSettings()
			if !st.AutoRefreshConfig {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			if err := e.tgConfig.Refresh(ctx, st); err != nil {
				e.log.Warn("tgconfig", "hourly refresh failed: %v", err)
			} else {
				e.log.Info("tgconfig", "refreshed Telegram proxy-secret and proxy-multi.conf")
			}
			cancel()
		}
	}
}

func (e *Engine) persistTraffic() {
	snaps := make(map[string][2]int64)
	e.mu.RLock()
	for id, inst := range e.instances {
		snaps[id] = [2]int64{inst.meter.UploadBytes(), inst.meter.DownloadBytes()}
	}
	e.mu.RUnlock()
	if err := e.store.SaveTrafficSnapshots(snaps); err != nil {
		e.log.Error("store", "save traffic snapshots failed: %v", err)
	}
}

// ResetTraffic zeroes traffic counters for a proxy and restarts it if it was paused for quota.
func (e *Engine) ResetTraffic(id string) error {
	e.mu.RLock()
	inst, ok := e.instances[id]
	e.mu.RUnlock()
	if ok {
		inst.meter.ResetTraffic()
	}
	p, err := e.store.UpdateProxy(id, func(px *config.Proxy) error {
		px.UploadBytes = 0
		px.DownloadBytes = 0
		return nil
	})
	if err != nil {
		return err
	}
	return e.ApplyProxy(p)
}

// RemoveProxy stops and removes a running proxy instance.
func (e *Engine) RemoveProxy(id string) {
	e.mu.Lock()
	if inst, ok := e.instances[id]; ok {
		e.stopInstanceLocked(inst)
		delete(e.instances, id)
	}
	e.mu.Unlock()
}

// ApplyProxy starts, stops, or reloads a single proxy instance based on its config.
func (e *Engine) ApplyProxy(p config.Proxy) error {
	e.mu.Lock()
	if old, ok := e.instances[p.ID]; ok {
		e.stopInstanceLocked(old)
		p.UploadBytes = old.meter.UploadBytes()
		p.DownloadBytes = old.meter.DownloadBytes()
		delete(e.instances, p.ID)
	}
	inst := &proxyInstance{
		cfg:    p,
		meter:  limiter.NewMeter(p.UploadBytes, p.DownloadBytes, p.Limits.QuotaBytes, p.Limits.UploadLimitKBps, p.Limits.DownloadLimitKBps, p.Limits.MaxConnections),
		status: config.StatusStopped,
	}
	if keyBytes, err := hex.DecodeString(p.SecretKey); err == nil && len(keyBytes) == 16 {
		copy(inst.secret[:], keyBytes)
	}
	if p.ADTag != "" {
		if tagBytes, err := hex.DecodeString(p.ADTag); err == nil && len(tagBytes) == 16 {
			inst.adTag = tagBytes
		}
	}

	// Detect incompatible configuration warnings upfront
	if p.EffectiveRelayMode() == config.RelayModeMiddle && p.Upstream.Type == config.UpstreamHTTP {
		inst.warning = "HTTP CONNECT does not expose BND.ADDR/BND.PORT; MiddleProxy/AD Tag will fall back to direct DC mode unless switched to direct or compatible SOCKS5."
	}

	e.instances[p.ID] = inst
	e.mu.Unlock()

	if !p.Enabled {
		return nil
	}
	if inst.meter.QuotaExceeded() {
		inst.mu.Lock()
		inst.status = config.StatusQuotaExceeded
		inst.mu.Unlock()
		return nil
	}
	if p.IsExpired(time.Now().UTC()) {
		inst.mu.Lock()
		inst.status = config.StatusExpired
		inst.mu.Unlock()
		return nil
	}

	addr := fmt.Sprintf("%s:%d", p.ListenHost, p.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		inst.mu.Lock()
		inst.status = config.StatusError
		inst.lastErr = err.Error()
		inst.mu.Unlock()
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	inst.mu.Lock()
	inst.listener = ln
	inst.ctx = ctx
	inst.cancel = cancel
	inst.status = config.StatusRunning
	inst.lastErr = ""
	inst.mu.Unlock()

	e.log.Info("proxy", "started %q on %s (type=%s, relay=%s, upstream=%s, sponsor=%v)",
		p.Name, addr, p.SecretType, p.EffectiveRelayMode(), p.Upstream.DisplayLabel(), p.ADTag != "")

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.acceptLoop(inst, ln, ctx)
	}()
	return nil
}

func (e *Engine) stopInstanceLocked(inst *proxyInstance) {
	inst.mu.Lock()
	if inst.listener != nil {
		_ = inst.listener.Close()
		inst.listener = nil
	}
	if inst.cancel != nil {
		inst.cancel()
		inst.cancel = nil
	}
	inst.status = config.StatusStopped
	inst.mu.Unlock()
}

// GetStatuses returns runtime telemetry for all proxies.
func (e *Engine) GetStatuses() map[string]ProxyStatus {
	globalHost := e.store.GetSettings().ServerPublicIP
	out := make(map[string]ProxyStatus)
	e.mu.RLock()
	defer e.mu.RUnlock()
	for id, inst := range e.instances {
		upBps, downBps := inst.meter.Sample()
		inst.mu.RLock()
		out[id] = ProxyStatus{
			ID:            id,
			Status:        inst.status,
			Error:         inst.lastErr,
			ActiveConns:   inst.meter.ActiveConns(),
			TotalConns:    inst.meter.TotalConns(),
			UploadBytes:   inst.meter.UploadBytes(),
			DownloadBytes: inst.meter.DownloadBytes(),
			UpBps:         upBps,
			DownBps:       downBps,
			FullSecret:    inst.cfg.FullSecret(),
			TGLink:        inst.cfg.TGLink(globalHost),
			WebLink:       inst.cfg.WebLink(globalHost),
			EffectiveMode: inst.cfg.EffectiveRelayMode(),
			Warning:       inst.warning,
		}
		inst.mu.RUnlock()
	}
	return out
}

func (e *Engine) acceptLoop(inst *proxyInstance, ln net.Listener, ctx context.Context) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			e.log.Debug("proxy", "%s accept error: %v", inst.cfg.Name, err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if inst.meter.QuotaExceeded() {
			_ = conn.Close()
			continue
		}
		if !inst.meter.AcquireConn() {
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer inst.meter.ReleaseConn()
			defer c.Close()
			e.handleClient(ctx, inst, c)
		}(conn)
	}
}

func (e *Engine) handleClient(ctx context.Context, inst *proxyInstance, rawConn net.Conn) {
	settings := e.store.GetSettings()
	_ = rawConn.SetReadDeadline(time.Now().Add(15 * time.Second))

	var streamConn net.Conn = rawConn
	if inst.cfg.SecretType == config.SecretTypeFakeTLS {
		hello, err := ReadAndVerifyFakeTLS(rawConn, inst.secret, e.replay, 2*time.Minute)
		if err != nil {
			return
		}
		if !hello.Valid {
			// Active probe or browser -> transparently proxy to real SNI domain if enabled
			if settings.EnableMaskFronting {
				frontDomain := hello.SNI
				if frontDomain == "" {
					frontDomain = inst.cfg.TLSDomain
				}
				e.frontProbe(ctx, rawConn, hello.RawRecord, frontDomain)
			}
			return
		}
		if err := WriteFakeTLSServerHello(rawConn, inst.secret, hello.Digest, hello.SessionID); err != nil {
			return
		}
		streamConn = NewFakeTLSConn(rawConn)
	}

	obf, err := ParseClientObfuscated2(streamConn, inst.secret)
	if err != nil {
		e.log.Debug("proxy", "%s handshake failed from %s: %v", inst.cfg.Name, rawConn.RemoteAddr(), err)
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	clientSide := NewStreamConn(streamConn, obf.ClientRead, obf.ClientWrite)

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Route via Telegram MiddleProxy when enabled (required for Sponsor Channel / AD tag).
	if inst.cfg.EffectiveRelayMode() == config.RelayModeMiddle {
		connected, err := e.relayMiddleProxy(connCtx, inst, rawConn, clientSide, obf, settings.NATPublicIP)
		if connected {
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
				e.log.Debug("middle", "%s DC%d session ended: %v", inst.cfg.Name, obf.DC, err)
			}
			return
		}
		e.log.Warn("middle", "%s middle-proxy relay unavailable (%v), falling back to direct DC%d", inst.cfg.Name, err, AbsDC(obf.DC))
	}

	// Direct-to-DC relay (works seamlessly with direct, SOCKS5, and HTTP CONNECT upstreams).
	if err := e.relayDirectDC(connCtx, inst, clientSide, obf); err != nil {
		e.log.Debug("proxy", "%s direct DC%d relay ended: %v", inst.cfg.Name, AbsDC(obf.DC), err)
	}
}

func (e *Engine) relayDirectDC(ctx context.Context, inst *proxyInstance, clientSide *StreamConn, obf *ObfuscatedSession) error {
	addrs := ResolveDirectAddrs(obf.DC)
	var upRes *upstream.DialResult
	var lastErr error
	for _, addr := range addrs {
		res, err := upstream.Dial(ctx, inst.cfg.Upstream, addr, 10*time.Second)
		if err == nil {
			upRes = res
			break
		}
		lastErr = err
	}
	if upRes == nil {
		return fmt.Errorf("all DC%d endpoints failed: %w", AbsDC(obf.DC), lastErr)
	}
	defer upRes.Conn.Close()

	// Perform server-side obfuscated2 handshake with Telegram DC using the same transport tag and DC ID.
	srvHdr, srvEnc, srvDec, err := ServerObfuscatedHeader(obf.ProtoTag, obf.DC)
	if err != nil {
		return err
	}
	if _, err := upRes.Conn.Write(srvHdr[:]); err != nil {
		return err
	}
	dcSide := NewStreamConn(upRes.Conn, srvDec, srvEnc)

	// Close upstream socket when context is cancelled (e.g. quota exceeded or proxy stopped).
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = upRes.Conn.Close()
		case <-done:
		}
	}()

	errCh := make(chan error, 2)
	go func() {
		errCh <- e.copyMetered(ctx, inst.meter, dcSide, clientSide, true)
	}()
	go func() {
		errCh <- e.copyMetered(ctx, inst.meter, clientSide, dcSide, false)
	}()
	return <-errCh
}

func (e *Engine) relayMiddleProxy(ctx context.Context, inst *proxyInstance, rawConn net.Conn, clientSide *StreamConn, obf *ObfuscatedSession, natIP string) (bool, error) {
	masterSecret := e.tgConfig.Secret()
	if len(masterSecret) < 32 {
		return false, errors.New("Telegram proxy-secret not cached yet")
	}

	addrs := e.tgConfig.MiddleAddrs(obf.DC)
	var mc *MiddleConn
	var lastErr error
	for _, addr := range addrs {
		c, err := DialMiddleProxy(ctx, inst.cfg.Upstream, addr, masterSecret, natIP)
		if err == nil {
			mc = c
			break
		}
		lastErr = err
	}
	if mc == nil {
		return false, fmt.Errorf("all middle-proxy endpoints failed: %w", lastErr)
	}
	defer mc.Close()
	e.log.Info("middle", "%s connected to middle-proxy for DC%d (sponsor=%v)", inst.cfg.Name, obf.DC, len(inst.adTag) == 16)

	extConnID := e.nextExtID.Add(1)
	clientTCP, _ := rawConn.RemoteAddr().(*net.TCPAddr)
	defer func() { _ = mc.WriteCloseExt(extConnID) }()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = mc.Close()
		case <-done:
		}
	}()

	errCh := make(chan error, 2)

	// Client -> MiddleProxy
	go func() {
		for {
			payload, err := ReadMTProtoFrame(clientSide, obf.ProtoTag)
			if err != nil {
				errCh <- err
				return
			}
			n := len(payload)
			if err := inst.meter.WaitUpload(ctx, n); err != nil {
				errCh <- err
				return
			}
			inst.meter.AddUpload(int64(n))
			if inst.meter.QuotaExceeded() {
				errCh <- errors.New("quota exceeded")
				return
			}
			if err := mc.WriteProxyReq(extConnID, clientTCP, obf.ProtoTag, inst.adTag, payload); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// MiddleProxy -> Client
	go func() {
		for {
			_, pkt, err := mc.ReadPacket()
			if err != nil {
				errCh <- err
				return
			}
			if len(pkt) < 4 {
				continue
			}
			op := binary.LittleEndian.Uint32(pkt[0:4])
			switch op {
			case RPCProxyAns:
				if len(pkt) < 16 {
					continue
				}
				ansConnID := int64(binary.LittleEndian.Uint64(pkt[8:16]))
				if ansConnID != extConnID {
					continue
				}
				data := pkt[16:]
				n := len(data)
				if err := inst.meter.WaitDownload(ctx, n); err != nil {
					errCh <- err
					return
				}
				inst.meter.AddDownload(int64(n))
				if inst.meter.QuotaExceeded() {
					errCh <- errors.New("quota exceeded")
					return
				}
				if err := WriteMTProtoFrame(clientSide, obf.ProtoTag, data); err != nil {
					errCh <- err
					return
				}
			case RPCCloseConn, RPCCloseExt:
				errCh <- io.EOF
				return
			case RPCPing:
				// Echo minimal pong
				if len(pkt) >= 12 {
					pong := make([]byte, 12)
					binary.LittleEndian.PutUint32(pong[0:4], RPCPong)
					copy(pong[4:12], pkt[4:12])
					_ = mc.WritePacket(pong)
				}
			}
		}
	}()

	return true, <-errCh
}

func (e *Engine) copyMetered(ctx context.Context, meter *limiter.Meter, dst io.Writer, src io.Reader, isUpload bool) error {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if isUpload {
				if err := meter.WaitUpload(ctx, n); err != nil {
					return err
				}
				meter.AddUpload(int64(n))
			} else {
				if err := meter.WaitDownload(ctx, n); err != nil {
					return err
				}
				meter.AddDownload(int64(n))
			}
			if meter.QuotaExceeded() {
				return errors.New("quota exceeded")
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			return rerr
		}
	}
}

// frontProbe transparently forwards non-matching TLS handshakes (browsers/DPI probes) to the real SNI domain.
func (e *Engine) frontProbe(ctx context.Context, client net.Conn, initialBytes []byte, domain string) {
	if domain == "" {
		return
	}
	d := net.Dialer{Timeout: 6 * time.Second}
	target, err := d.DialContext(ctx, "tcp", net.JoinHostPort(domain, "443"))
	if err != nil {
		return
	}
	defer target.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	_ = target.SetDeadline(time.Now().Add(30 * time.Second))
	if len(initialBytes) > 0 {
		if _, err := target.Write(initialBytes); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
	<-done
}
