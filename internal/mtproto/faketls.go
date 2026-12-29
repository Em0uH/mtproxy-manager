package mtproto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	tlsRecordHandshake = 0x16
	tlsRecordCCS       = 0x14
	tlsRecordAppData   = 0x17
	tlsMaxRecordSize   = 16384
)

// ReplayCache prevents active replay attacks against Fake-TLS ClientHello digests.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	ttl     time.Duration
	lastGC  time.Time
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &ReplayCache{
		entries: make(map[[32]byte]time.Time),
		ttl:     ttl,
		lastGC:  time.Now(),
	}
}

// SeenOrAdd returns true if digest was already seen within TTL; otherwise records it.
func (c *ReplayCache) SeenOrAdd(digest [32]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Sub(c.lastGC) > time.Minute {
		for k, exp := range c.entries {
			if now.After(exp) {
				delete(c.entries, k)
			}
		}
		c.lastGC = now
	}
	if exp, ok := c.entries[digest]; ok && now.Before(exp) {
		return true
	}
	c.entries[digest] = now.Add(c.ttl)
	return false
}

// FakeTLSHelloResult describes the outcome of inspecting a Fake-TLS ClientHello.
type FakeTLSHelloResult struct {
	Valid       bool
	SNI         string
	SessionID   []byte
	RawRecord   []byte // Complete raw TLS record bytes (used to forward probes to real SNI host)
	Digest      [32]byte
	Timestamp   int64
	FailureText string
}

// ReadAndVerifyFakeTLS reads the initial TLS ClientHello record and verifies the Telegram Fake-TLS HMAC-SHA256 digest.
func ReadAndVerifyFakeTLS(r io.Reader, secretKey [16]byte, replay *ReplayCache, maxSkew time.Duration) (*FakeTLSHelloResult, error) {
	if maxSkew <= 0 {
		maxSkew = 2 * time.Minute
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	// Must be TLS Handshake record (0x16, 0x03, 0x01 or 0x03)
	if hdr[0] != tlsRecordHandshake || hdr[1] != 0x03 {
		return &FakeTLSHelloResult{Valid: false, RawRecord: append([]byte(nil), hdr[:]...), FailureText: "not TLS handshake"}, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 40 || recLen > 16*1024 {
		return &FakeTLSHelloResult{Valid: false, RawRecord: append([]byte(nil), hdr[:]...), FailureText: "invalid ClientHello length"}, nil
	}

	raw := make([]byte, 5+recLen)
	copy(raw[0:5], hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return nil, err
	}
	res := &FakeTLSHelloResult{RawRecord: raw}

	// Handshake header inside record: type (1B=0x01 ClientHello), len (3B), version (2B), random (32B)
	if raw[5] != 0x01 || len(raw) < 5+4+2+32+1 {
		res.FailureText = "not ClientHello"
		return res, nil
	}
	clientRandomOffset := 5 + 4 + 2
	var clientRandom [32]byte
	copy(clientRandom[:], raw[clientRandomOffset:clientRandomOffset+32])
	res.Digest = clientRandom

	// Compute HMAC-SHA256 over the ClientHello record with the 32-byte client_random zeroed out.
	zeroed := make([]byte, len(raw))
	copy(zeroed, raw)
	for i := 0; i < 32; i++ {
		zeroed[clientRandomOffset+i] = 0
	}

	mac := hmac.New(sha256.New, secretKey[:])
	mac.Write(zeroed)
	expected := mac.Sum(nil)

	// Last 4 bytes of XOR(clientRandom, expected) encode the client Unix timestamp (LE uint32).
	var xored [32]byte
	for i := 0; i < 32; i++ {
		xored[i] = clientRandom[i] ^ expected[i]
	}
	// First 28 bytes must be all zeros.
	for i := 0; i < 28; i++ {
		if xored[i] != 0 {
			res.SNI = extractClientHelloSNI(raw[5:])
			res.FailureText = "digest mismatch"
			return res, nil
		}
	}
	ts := int64(binary.LittleEndian.Uint32(xored[28:32]))
	res.Timestamp = ts
	now := time.Now().Unix()
	diff := now - ts
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > maxSkew {
		res.SNI = extractClientHelloSNI(raw[5:])
		res.FailureText = "timestamp skew exceeded"
		return res, nil
	}

	if replay != nil && replay.SeenOrAdd(clientRandom) {
		res.SNI = extractClientHelloSNI(raw[5:])
		res.FailureText = "replay detected"
		return res, nil
	}

	// Extract SessionID (follows 32-byte random)
	sidOffset := clientRandomOffset + 32
	if sidOffset < len(raw) {
		sidLen := int(raw[sidOffset])
		if sidOffset+1+sidLen <= len(raw) {
			res.SessionID = append([]byte(nil), raw[sidOffset+1:sidOffset+1+sidLen]...)
		}
	}
	res.SNI = extractClientHelloSNI(raw[5:])
	res.Valid = true
	return res, nil
}

// WriteFakeTLSServerHello replies with TLS 1.3 ServerHello + ChangeCipherSpec + fake ApplicationData
// authenticated with HMAC-SHA256(secretKey, clientRandom || serverHelloWithZeroRandom || ccs || appData).
func WriteFakeTLSServerHello(w io.Writer, secretKey [16]byte, clientRandom [32]byte, sessionID []byte) error {
	// Generate a random 32-byte X25519-like key_share payload
	var keyShare [32]byte
	_, _ = rand.Read(keyShare[:])

	// Build extensions: supported_versions (TLS 1.3 = 0x0304) + key_share (x25519 = 0x001d)
	exts := make([]byte, 0, 48)
	// supported_versions: type 0x002b, len 2, 0x0304
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share: type 0x0033, len 36, group 0x001d, key_len 32, key[32]
	exts = append(exts, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	exts = append(exts, keyShare[:]...)

	// Build ServerHello body
	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)              // legacy_version TLS 1.2
	randomOffset := len(body)
	body = append(body, make([]byte, 32)...)     // placeholder server_random
	body = append(body, byte(len(sessionID)))    // legacy_session_id_echo length
	body = append(body, sessionID...)            // legacy_session_id_echo
	body = append(body, 0x13, 0x01)              // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)                    // compression method null
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], uint16(len(exts)))
	body = append(body, extLenBuf[:]...)
	body = append(body, exts...)

	// Handshake wrapper: 0x02 (ServerHello) + 3-byte length + body
	hsLen := len(body)
	shRecord := make([]byte, 5+4+hsLen)
	shRecord[0] = tlsRecordHandshake
	shRecord[1] = 0x03
	shRecord[2] = 0x03
	binary.BigEndian.PutUint16(shRecord[3:5], uint16(4+hsLen))
	shRecord[5] = 0x02
	shRecord[6] = byte(hsLen >> 16)
	shRecord[7] = byte(hsLen >> 8)
	shRecord[8] = byte(hsLen)
	copy(shRecord[9:], body)
	recRandomOffset := 9 + randomOffset

	// ChangeCipherSpec record (fixed 6 bytes)
	ccs := []byte{tlsRecordCCS, 0x03, 0x03, 0x00, 0x01, 0x01}

	// Fake encrypted ServerHello/Certificate ApplicationData record (random size 1024..2048 bytes)
	var sizeByte [2]byte
	_, _ = rand.Read(sizeByte[:])
	padLen := 1024 + int(binary.BigEndian.Uint16(sizeByte[:])%1024)
	appRec := make([]byte, 5+padLen)
	appRec[0] = tlsRecordAppData
	appRec[1] = 0x03
	appRec[2] = 0x03
	binary.BigEndian.PutUint16(appRec[3:5], uint16(padLen))
	_, _ = rand.Read(appRec[5:])

	// Compute server_random = HMAC-SHA256(secretKey, clientRandom || shRecord(zeroed) || ccs || appRec)
	mac := hmac.New(sha256.New, secretKey[:])
	mac.Write(clientRandom[:])
	mac.Write(shRecord)
	mac.Write(ccs)
	mac.Write(appRec)
	digest := mac.Sum(nil)
	copy(shRecord[recRandomOffset:recRandomOffset+32], digest)

	out := make([]byte, 0, len(shRecord)+len(ccs)+len(appRec))
	out = append(out, shRecord...)
	out = append(out, ccs...)
	out = append(out, appRec...)
	_, err := w.Write(out)
	return err
}

// extractClientHelloSNI parses the Server Name Indication extension from a TLS Handshake body.
func extractClientHelloSNI(hs []byte) string {
	// Skip type(1)+len(3)+ver(2)+random(32) = 38
	if len(hs) < 39 {
		return ""
	}
	pos := 38
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return ""
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	if end > len(hs) {
		end = len(hs)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// server_name list
			listLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			if 2+listLen <= extLen && hs[pos+2] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(hs[pos+3 : pos+5]))
				if 5+nameLen <= extLen {
					return string(hs[pos+5 : pos+5+nameLen])
				}
			}
		}
		pos += extLen
	}
	return ""
}

// FakeTLSConn wraps a net.Conn to strip/add TLS 1.3 ApplicationData records around MTProto stream bytes.
type FakeTLSConn struct {
	net.Conn
	readBuf []byte
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func NewFakeTLSConn(conn net.Conn) *FakeTLSConn {
	return &FakeTLSConn{Conn: conn}
}

func (c *FakeTLSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 64*1024 {
			return 0, errors.New("TLS record too large")
		}
		payload := make([]byte, recLen)
		if recLen > 0 {
			if _, err := io.ReadFull(c.Conn, payload); err != nil {
				return 0, err
			}
		}
		// Clients typically emit one ChangeCipherSpec (0x14) right after ServerHello; skip it transparently.
		if recType == tlsRecordCCS {
			continue
		}
		if recType == 0x15 { // TLS Alert
			return 0, io.EOF
		}
		if recType != tlsRecordAppData {
			return 0, fmt.Errorf("unexpected TLS record type: 0x%02x", recType)
		}
		n := copy(p, payload)
		if n < len(payload) {
			c.readBuf = payload[n:]
		}
		return n, nil
	}
}

func (c *FakeTLSConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := len(p)
		if chunk > tlsMaxRecordSize {
			chunk = tlsMaxRecordSize
		}
		frame := make([]byte, 5+chunk)
		frame[0] = tlsRecordAppData
		frame[1] = 0x03
		frame[2] = 0x03
		binary.BigEndian.PutUint16(frame[3:5], uint16(chunk))
		copy(frame[5:], p[:chunk])
		if _, err := c.Conn.Write(frame); err != nil {
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}
