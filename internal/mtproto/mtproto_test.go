package mtproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/limiter"
	"mtproxy-manager/internal/store"
	"mtproxy-manager/internal/upstream"
)

func TestSecretParsingAndLinks(t *testing.T) {
	key, err := config.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("expected 32 hex chars, got %d", len(key))
	}

	p := config.Proxy{
		Name:       "Test",
		Port:       443,
		SecretType: config.SecretTypeFakeTLS,
		SecretKey:  key,
		TLSDomain:  "cloudflare.com",
		ADTag:      strings.Repeat("a", 32),
		RelayMode:  config.RelayModeAuto,
		Upstream:   config.UpstreamConfig{Type: config.UpstreamDirect},
	}
	if err := p.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	full := p.FullSecret()
	if !strings.HasPrefix(full, "ee"+key) {
		t.Fatalf("unexpected FakeTLS full secret: %s", full)
	}
	gotKey, gotType, gotDom, ok := config.ParseSecretInput(full)
	if !ok || gotKey != key || gotType != config.SecretTypeFakeTLS || gotDom != "cloudflare.com" {
		t.Fatalf("ParseSecretInput mismatch: ok=%v key=%s type=%s dom=%s", ok, gotKey, gotType, gotDom)
	}
	if p.EffectiveRelayMode() != config.RelayModeMiddle {
		t.Fatalf("expected middle mode when ad_tag set")
	}
	link := p.TGLink("203.0.113.10")
	if !strings.Contains(link, "tg://proxy?") || !strings.Contains(link, "server=203.0.113.10") || !strings.Contains(link, "port=443") {
		t.Fatalf("unexpected tg link: %s", link)
	}
}

func TestObfuscated2RoundTrip(t *testing.T) {
	var secret [16]byte
	_, _ = rand.Read(secret[:])

	hdr, cEnc, cDec, err := ClientObfuscatedHeader(ProtoTagPaddedIntermediate, -4, secret)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ParseClientObfuscated2Bytes(hdr, secret)
	if err != nil {
		t.Fatalf("ParseClientObfuscated2Bytes failed: %v", err)
	}
	if sess.DC != -4 || sess.ProtoTag != ProtoTagPaddedIntermediate {
		t.Fatalf("unexpected DC=%d proto=0x%x", sess.DC, sess.ProtoTag)
	}

	msg := []byte("hello MTProto obfuscated2 payload!!")
	encBuf := make([]byte, len(msg))
	cEnc.XORKeyStream(encBuf, msg)
	decBuf := make([]byte, len(msg))
	sess.ClientRead.XORKeyStream(decBuf, encBuf)
	if !bytes.Equal(msg, decBuf) {
		t.Fatalf("client->server decrypt mismatch")
	}

	reply := []byte("server reply back to telegram client")
	srvEnc := make([]byte, len(reply))
	sess.ClientWrite.XORKeyStream(srvEnc, reply)
	cliDec := make([]byte, len(reply))
	cDec.XORKeyStream(cliDec, srvEnc)
	if !bytes.Equal(reply, cliDec) {
		t.Fatalf("server->client decrypt mismatch")
	}

	// Wrong secret must fail
	var wrong [16]byte
	wrong[0] = ^secret[0]
	if _, err := ParseClientObfuscated2Bytes(hdr, wrong); err == nil {
		t.Fatalf("expected error with wrong secret")
	}
}

func buildFakeTLSClientHello(secret [16]byte, sni string, ts int64) ([]byte, [32]byte) {
	// Build minimal TLS ClientHello with SNI extension
	sniExt := make([]byte, 0, 9+len(sni))
	sniExt = append(sniExt, 0x00, 0x00) // server_name
	listLen := 3 + len(sni)
	extLen := 2 + listLen
	sniExt = append(sniExt, byte(extLen>>8), byte(extLen), byte(listLen>>8), byte(listLen), 0x00, byte(len(sni)>>8), byte(len(sni)))
	sniExt = append(sniExt, sni...)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03) // version
	randomOffset := len(body)
	body = append(body, make([]byte, 32)...) // random placeholder
	body = append(body, 0x20)                // session id len = 32
	body = append(body, make([]byte, 32)...) // session id
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(sniExt)>>8), byte(len(sniExt)))
	body = append(body, sniExt...)

	hsLen := len(body)
	rec := make([]byte, 5+4+hsLen)
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+hsLen))
	rec[5] = 0x01
	rec[6] = byte(hsLen >> 16)
	rec[7] = byte(hsLen >> 8)
	rec[8] = byte(hsLen)
	copy(rec[9:], body)

	mac := hmac.New(sha256.New, secret[:])
	mac.Write(rec)
	digest := mac.Sum(nil)

	var cr [32]byte
	copy(cr[:], digest)
	var tsBytes [4]byte
	binary.LittleEndian.PutUint32(tsBytes[:], uint32(ts))
	for i := 0; i < 4; i++ {
		cr[28+i] ^= tsBytes[i]
	}
	recRandomOff := 9 + randomOffset
	copy(rec[recRandomOff:recRandomOff+32], cr[:])
	return rec, cr
}

func TestFakeTLSHandshakeAndReplay(t *testing.T) {
	var secret [16]byte
	_, _ = rand.Read(secret[:])
	replay := NewReplayCache(time.Minute)

	helloBytes, cr := buildFakeTLSClientHello(secret, "cloudflare.com", time.Now().Unix())
	res, err := ReadAndVerifyFakeTLS(bytes.NewReader(helloBytes), secret, replay, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.SNI != "cloudflare.com" {
		t.Fatalf("expected valid FakeTLS with SNI cloudflare.com, got valid=%v sni=%q err=%s", res.Valid, res.SNI, res.FailureText)
	}

	// Replay of the exact same ClientHello must be rejected
	res2, err := ReadAndVerifyFakeTLS(bytes.NewReader(helloBytes), secret, replay, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Valid || res2.FailureText != "replay detected" {
		t.Fatalf("expected replay rejection, got valid=%v reason=%s", res2.Valid, res2.FailureText)
	}

	// ServerHello must produce valid TLS Handshake + CCS + AppData sequence
	var out bytes.Buffer
	if err := WriteFakeTLSServerHello(&out, secret, cr, res.SessionID); err != nil {
		t.Fatal(err)
	}
	data := out.Bytes()
	if data[0] != 0x16 {
		t.Fatalf("expected ServerHello record 0x16, got 0x%02x", data[0])
	}
	shLen := int(binary.BigEndian.Uint16(data[3:5]))
	if data[5+shLen] != 0x14 {
		t.Fatalf("expected CCS record 0x14 after ServerHello")
	}

	// FakeTLSConn roundtrip
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	fc1 := NewFakeTLSConn(c1)
	fc2 := NewFakeTLSConn(c2)
	payload := bytes.Repeat([]byte("TG"), 1024)
	go func() {
		_, _ = fc1.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(fc2, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("FakeTLSConn payload mismatch")
	}
}

func TestParseProxyConfig(t *testing.T) {
	sample := `
# Telegram config
default 2;
proxy_for 1 149.154.175.50:8888;
proxy_for 2 149.154.167.50:8888;
proxy_for -2 149.154.161.184:8888;
proxy_for 2 149.154.167.51:8888;
proxy_for 4 [2001:067c:04e8:f004::d]:8888;
`
	dcs, def, err := ParseProxyConfig(sample)
	if err != nil {
		t.Fatal(err)
	}
	if def != 2 || len(dcs[2]) != 2 || dcs[1][0] != "149.154.175.50:8888" || dcs[-2][0] != "149.154.161.184:8888" {
		t.Fatalf("unexpected parsed config: def=%d dcs=%v", def, dcs)
	}
}

func TestMiddleProxyKeyDerivationAndRPC(t *testing.T) {
	var sn, cn [16]byte
	copy(sn[:], []byte("0123456789abcdef"))
	copy(cn[:], []byte("fedcba9876543210"))
	secret := bytes.Repeat([]byte{0x42}, 128)
	k1, iv1 := DeriveMiddleAESKeys(sn, cn, 1700000000, net.ParseIP("10.0.0.2"), net.ParseIP("149.154.167.50"), 54321, 8888, "CLIENT", secret)
	k2, iv2 := DeriveMiddleAESKeys(sn, cn, 1700000000, net.ParseIP("10.0.0.2"), net.ParseIP("149.154.167.50"), 54321, 8888, "SERVER", secret)
	if k1 == k2 || iv1 == iv2 {
		t.Fatal("CLIENT and SERVER keys/IVs must differ")
	}
	// Changing source port must change derived key
	k3, _ := DeriveMiddleAESKeys(sn, cn, 1700000000, net.ParseIP("10.0.0.2"), net.ParseIP("149.154.167.50"), 54322, 8888, "CLIENT", secret)
	if k1 == k3 {
		t.Fatal("changing client port must change MiddleProxy derived key")
	}

	// Plain RPC packet roundtrip
	pkt := encodeRPCPacket(7, []byte("test-rpc"))
	seq, body, err := readPlainRPC(bytes.NewReader(pkt))
	if err != nil || seq != 7 || string(body) != "test-rpc" {
		t.Fatalf("plain RPC roundtrip failed: seq=%d body=%q err=%v", seq, body, err)
	}

	// Encrypted RPC roundtrip verifying uint32(4) padding, RPC_PROXY_REQ flags, and TL_PROXY_TAG TL-string encoding
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	encBlk, _ := aes.NewCipher(k1[:])
	decBlk, _ := aes.NewCipher(k2[:])
	// Mirror sides for testing
	sender := &MiddleConn{conn: c1, encBlock: encBlk, decBlock: decBlk, encIV: iv1, decIV: iv2, localIP: net.ParseIP("185.71.219.86"), localPort: 40000}
	receiver := &MiddleConn{conn: c2, encBlock: decBlk, decBlock: encBlk, encIV: iv2, decIV: iv1}

	adTag := bytes.Repeat([]byte{0xab}, 16)
	unencMsg := make([]byte, 24) // starts with 8 zero bytes -> auth_key_id == 0
	go func() {
		_ = sender.WriteProxyReq(999, &net.TCPAddr{IP: net.ParseIP("1.2.3.4"), Port: 55555}, ProtoTagPaddedIntermediate, adTag, unencMsg)
	}()
	rseq, rbody, err := receiver.ReadPacket()
	if err != nil {
		t.Fatalf("receiver ReadPacket failed: %v", err)
	}
	if rseq != 0 {
		t.Fatalf("expected seq 0, got %d", rseq)
	}
	op := binary.LittleEndian.Uint32(rbody[0:4])
	flags := binary.LittleEndian.Uint32(rbody[4:8])
	wantFlags := FlagMTFront | FlagExtMode2 | FlagMedium | FlagPad | FlagHasExtra | FlagNotEncrypted
	if op != RPCProxyReq || flags != wantFlags {
		t.Fatalf("unexpected RPC_PROXY_REQ op=0x%08x flags=0x%08x want=0x%08x", op, flags, wantFlags)
	}
	// Offset after op(4)+flags(4)+connID(8)+remoteIP(16)+remotePort(4)+ourIP(16)+ourPort(4) = 56
	extraSize := binary.LittleEndian.Uint32(rbody[56:60])
	proxyTagOp := binary.LittleEndian.Uint32(rbody[60:64])
	strLen := rbody[64]
	if extraSize != 24 || proxyTagOp != TLProxyTag || strLen != 16 || !bytes.Equal(rbody[65:81], adTag) {
		t.Fatalf("invalid TL_PROXY_TAG encoding: extraSize=%d op=0x%08x strLen=%d", extraSize, proxyTagOp, strLen)
	}

	// Verify encrypted message does NOT set FlagNotEncrypted
	encMsg := bytes.Repeat([]byte{0x11}, 24)
	go func() {
		_ = sender.WriteProxyReq(999, nil, ProtoTagIntermediate, adTag, encMsg)
	}()
	_, rbody2, err := receiver.ReadPacket()
	if err != nil {
		t.Fatalf("receiver ReadPacket 2 failed: %v", err)
	}
	flags2 := binary.LittleEndian.Uint32(rbody2[4:8])
	if flags2&FlagNotEncrypted != 0 || flags2&FlagPad != 0 {
		t.Fatalf("encrypted intermediate packet must not set FlagNotEncrypted/FlagPad: flags=0x%08x", flags2)
	}
}

func TestLimiterAndQuota(t *testing.T) {
	m := limiter.NewMeter(0, 0, 1000, 100, 100, 2)
	if !m.AcquireConn() || !m.AcquireConn() {
		t.Fatal("expected first two connections allowed")
	}
	if m.AcquireConn() {
		t.Fatal("expected third connection rejected by max_connections=2")
	}
	m.ReleaseConn()
	if !m.AcquireConn() {
		t.Fatal("expected connection allowed after release")
	}
	m.AddUpload(600)
	if m.QuotaExceeded() {
		t.Fatal("quota should not be exceeded at 600/1000")
	}
	m.AddDownload(450)
	if !m.QuotaExceeded() {
		t.Fatal("quota should be exceeded at 1050/1000")
	}
	m.ResetTraffic()
	if m.QuotaExceeded() || m.TotalBytes() != 0 {
		t.Fatal("traffic reset failed")
	}

	// Verify Wait blocks roughly proportionally once burst is drained (use small 64 KB/s limit)
	b := limiter.NewBucket(64)
	ctx := context.Background()
	start := time.Now()
	if err := b.Wait(ctx, 48*1024); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatalf("expected limiter to throttle after burst, elapsed=%v", time.Since(start))
	}
}

func TestSOCKS5AndHTTPConnectUpstreams(t *testing.T) {
	// Echo target TCP server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock SOCKS5 server with auth returning explicit BND.ADDR 198.51.100.7:44444
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer s5Ln.Close()
	go func() {
		c, err := s5Ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [4]byte
		_, _ = io.ReadFull(c, greet[:])
		_, _ = c.Write([]byte{0x05, 0x02}) // require user/pass
		var authHdr [2]byte
		_, _ = io.ReadFull(c, authHdr[:])
		u := make([]byte, authHdr[1])
		_, _ = io.ReadFull(c, u)
		var pLen [1]byte
		_, _ = io.ReadFull(c, pLen[:])
		pw := make([]byte, pLen[0])
		_, _ = io.ReadFull(c, pw)
		if string(u) != "alice" || string(pw) != "secret" {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
		var req [4]byte
		_, _ = io.ReadFull(c, req[:])
		var ip [4]byte
		_, _ = io.ReadFull(c, ip[:])
		var portB [2]byte
		_, _ = io.ReadFull(c, portB[:])
		target := net.JoinHostPort(net.IP(ip[:]).String(), "0")
		_ = target
		up, err := net.Dial("tcp", echoLn.Addr().String())
		if err != nil {
			return
		}
		defer up.Close()
		// Reply with non-zero BND.ADDR 198.51.100.7:44444
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 198, 51, 100, 7, 0xad, 0x9c})
		go io.Copy(up, c)
		_, _ = io.Copy(c, up)
	}()

	s5Addr := s5Ln.Addr().(*net.TCPAddr)
	res, err := upstream.Dial(context.Background(), config.UpstreamConfig{
		Type:     config.UpstreamSOCKS5,
		Host:     "127.0.0.1",
		Port:     s5Addr.Port,
		Username: "alice",
		Password: "secret",
	}, echoLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("SOCKS5 dial failed: %v", err)
	}
	defer res.Conn.Close()
	if !res.HasValidBoundAddr() || res.BoundIP.String() != "198.51.100.7" || res.BoundPort != 44444 {
		t.Fatalf("unexpected SOCKS5 BND addr: %v:%d", res.BoundIP, res.BoundPort)
	}
	_, _ = res.Conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(res.Conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("SOCKS5 echo failed: %q err=%v", buf, err)
	}

	// Mock HTTP CONNECT proxy server
	httpProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method", 405)
			return
		}
		if r.Header.Get("Proxy-Authorization") == "" {
			http.Error(w, "auth", 407)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack", 500)
			return
		}
		cc, rw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		go func() {
			defer up.Close()
			defer cc.Close()
			_, _ = io.Copy(up, bufio.NewReader(rw))
		}()
		go func() {
			_, _ = io.Copy(cc, up)
		}()
	}))
	defer httpProxy.Close()
	hpAddr := httpProxy.Listener.Addr().(*net.TCPAddr)
	hRes, err := upstream.Dial(context.Background(), config.UpstreamConfig{
		Type:     config.UpstreamHTTP,
		Host:     "127.0.0.1",
		Port:     hpAddr.Port,
		Username: "bob",
		Password: "pw",
	}, echoLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("HTTP CONNECT dial failed: %v", err)
	}
	defer hRes.Conn.Close()
	_, _ = hRes.Conn.Write([]byte("pong"))
	buf2 := make([]byte, 4)
	if _, err := io.ReadFull(hRes.Conn, buf2); err != nil || string(buf2) != "pong" {
		t.Fatalf("HTTP CONNECT echo failed: %q err=%v", buf2, err)
	}
}

func TestStorePersistenceAndAuth(t *testing.T) {
	dir := t.TempDir()
	st, genPass, err := store.Open(dir, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if genPass == "" {
		t.Fatal("expected generated password on first run")
	}
	if !st.VerifyAdmin("admin", genPass) {
		t.Fatal("VerifyAdmin failed for generated password")
	}
	if st.VerifyAdmin("admin", "wrongpass") {
		t.Fatal("VerifyAdmin succeeded for wrong password")
	}
	keyHex := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 16))
	px, err := st.AddProxy(config.Proxy{
		Name:       "Alpha",
		Enabled:    true,
		Port:       9443,
		SecretType: config.SecretTypeFakeTLS,
		SecretKey:  keyHex,
		TLSDomain:  "example.com",
		Upstream:   config.UpstreamConfig{Type: config.UpstreamDirect},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Reload from disk
	st2, gen2, err := store.Open(dir, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if gen2 != "" {
		t.Fatal("should not regenerate password on reload")
	}
	got, ok := st2.GetProxy(px.ID)
	if !ok || got.Name != "Alpha" || got.Port != 9443 {
		t.Fatalf("reload mismatch: ok=%v got=%+v", ok, got)
	}
}
