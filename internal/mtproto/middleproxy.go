package mtproto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"mtproxy-manager/internal/config"
	"mtproxy-manager/internal/upstream"
)

// MiddleConn represents an authenticated, AES-256-CBC encrypted TCP RPC session to a Telegram Middle-Proxy.
type MiddleConn struct {
	conn       net.Conn
	writeMu    sync.Mutex
	encBlock   cipher.Block
	decBlock   cipher.Block
	encIV      [16]byte
	decIV      [16]byte
	sendSeq    int32
	recvSeq    int32
	decBuf     []byte
	localIP    net.IP
	localPort  int
	remoteIP   net.IP
	remotePort int
}

// DeriveMiddleAESKeys derives the 32-byte AES-256 key and 16-byte IV matching MTProxy/net/net-crypto-aes.c:
// str := nonce_server . nonce_client . client_ts . server_ip . client_port . purpose . client_ip . server_port . secret . nonce_server . [client_ipv6 . server_ipv6] . nonce_client
// key := MD5(str[1:])[:12] . SHA1(str)[:20]
// iv  := MD5(str[2:])
func DeriveMiddleAESKeys(
	serverNonce, clientNonce [16]byte,
	clientTS int32,
	clientIP, serverIP net.IP,
	clientPort, serverPort int,
	purpose string,
	masterSecret []byte,
) (key [32]byte, iv [16]byte) {
	var buf bytes.Buffer
	buf.Write(serverNonce[:])
	buf.Write(clientNonce[:])

	var tsBuf [4]byte
	binary.LittleEndian.PutUint32(tsBuf[:], uint32(clientTS))
	buf.Write(tsBuf[:])

	c4 := clientIP.To4()
	s4 := serverIP.To4()
	isV6 := c4 == nil || s4 == nil

	var ipBuf [4]byte
	var portBuf [2]byte

	if isV6 {
		buf.Write([]byte{0, 0, 0, 0})
	} else {
		// Little-endian IPv4 uint32 (reversed network byte order)
		ipBuf[0], ipBuf[1], ipBuf[2], ipBuf[3] = c4[3], c4[2], c4[1], c4[0]
		var sipBuf [4]byte
		sipBuf[0], sipBuf[1], sipBuf[2], sipBuf[3] = s4[3], s4[2], s4[1], s4[0]
		buf.Write(sipBuf[:])
	}

	binary.LittleEndian.PutUint16(portBuf[:], uint16(clientPort))
	buf.Write(portBuf[:])

	buf.WriteString(purpose)

	if isV6 {
		buf.Write([]byte{0, 0, 0, 0})
	} else {
		buf.Write(ipBuf[:])
	}

	binary.LittleEndian.PutUint16(portBuf[:], uint16(serverPort))
	buf.Write(portBuf[:])

	buf.Write(masterSecret)
	buf.Write(serverNonce[:])
	if isV6 {
		buf.Write(clientIP.To16())
		buf.Write(serverIP.To16())
	}
	buf.Write(clientNonce[:])

	raw := buf.Bytes()
	md5Key := md5.Sum(raw[1:])
	sha1Key := sha1.Sum(raw)
	copy(key[0:12], md5Key[0:12])
	copy(key[12:32], sha1Key[0:20])

	md5IV := md5.Sum(raw[2:])
	copy(iv[:], md5IV[:])
	return key, iv
}

// DialMiddleProxy opens an authenticated RPC session to a Telegram middle proxy for the given DC.
func DialMiddleProxy(
	ctx context.Context,
	upCfg config.UpstreamConfig,
	targetAddr string,
	masterSecret []byte,
	natPublicIP string,
) (*MiddleConn, error) {
	if len(masterSecret) < 32 {
		return nil, errors.New("proxy-secret is missing or invalid (refresh Telegram config first)")
	}
	if upCfg.Type == config.UpstreamHTTP {
		return nil, errors.New("HTTP CONNECT upstream does not provide BND.ADDR/BND.PORT required by Telegram MiddleProxy")
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	remotePort, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	remoteIP := net.ParseIP(host)
	if remoteIP == nil {
		ips, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if rerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve middle proxy %s failed", host)
		}
		remoteIP = ips[0].IP
	}

	dialRes, err := upstream.Dial(ctx, upCfg, targetAddr, 8*time.Second)
	if err != nil {
		return nil, err
	}
	conn := dialRes.Conn
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()

	var localIP net.IP
	localPort := dialRes.BoundPort

	if dialRes.ViaProxy {
		if !dialRes.HasValidBoundAddr() {
			err = errors.New("SOCKS5 server returned unspecified BND.ADDR/BND.PORT (use danted/3proxy or switch relay mode to direct)")
			return nil, err
		}
		localIP = dialRes.BoundIP
	} else {
		if natPublicIP != "" {
			if parsed := net.ParseIP(natPublicIP); parsed != nil {
				localIP = parsed
			}
		}
		if localIP == nil {
			localIP = dialRes.BoundIP
		}
		if localIP == nil || localPort <= 0 {
			err = errors.New("cannot determine local socket IP/port for MiddleProxy key derivation")
			return nil, err
		}
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Step 1: Send RPC_NONCE (seq_no = -2)
	var clientNonce [16]byte
	if _, err = rand.Read(clientNonce[:]); err != nil {
		return nil, err
	}
	keySelect := binary.LittleEndian.Uint32(masterSecret[0:4])
	clientTS := int32(time.Now().Unix())

	noncePayload := make([]byte, 32)
	binary.LittleEndian.PutUint32(noncePayload[0:4], RPCNonce)
	binary.LittleEndian.PutUint32(noncePayload[4:8], keySelect)
	binary.LittleEndian.PutUint32(noncePayload[8:12], RPCCryptoAES)
	binary.LittleEndian.PutUint32(noncePayload[12:16], uint32(clientTS))
	copy(noncePayload[16:32], clientNonce[:])

	if err = writePlainRPC(conn, -2, noncePayload); err != nil {
		return nil, fmt.Errorf("send RPC_NONCE: %w", err)
	}

	// Step 2: Receive server RPC_NONCE
	srvSeq, srvPayload, err := readPlainRPC(conn)
	if err != nil {
		return nil, fmt.Errorf("read server RPC_NONCE: %w", err)
	}
	if srvSeq != -2 || len(srvPayload) < 32 {
		err = fmt.Errorf("unexpected server RPC_NONCE seq=%d len=%d", srvSeq, len(srvPayload))
		return nil, err
	}
	srvType := binary.LittleEndian.Uint32(srvPayload[0:4])
	if srvType != RPCNonce {
		err = fmt.Errorf("expected RPC_NONCE (0x%08x), got 0x%08x", RPCNonce, srvType)
		return nil, err
	}
	var serverNonce [16]byte
	copy(serverNonce[:], srvPayload[16:32])

	// Step 3: Derive AES-256-CBC keys for CLIENT (encrypt) and SERVER (decrypt)
	encKey, encIV := DeriveMiddleAESKeys(serverNonce, clientNonce, clientTS, localIP, remoteIP, localPort, remotePort, "CLIENT", masterSecret)
	decKey, decIV := DeriveMiddleAESKeys(serverNonce, clientNonce, clientTS, localIP, remoteIP, localPort, remotePort, "SERVER", masterSecret)

	encBlock, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, err
	}
	decBlock, err := aes.NewCipher(decKey[:])
	if err != nil {
		return nil, err
	}

	mc := &MiddleConn{
		conn:       conn,
		encBlock:   encBlock,
		decBlock:   decBlock,
		encIV:      encIV,
		decIV:      decIV,
		sendSeq:    -1,
		recvSeq:    -1,
		localIP:    localIP,
		localPort:  localPort,
		remoteIP:   remoteIP,
		remotePort: remotePort,
	}

	// Step 4: Send encrypted RPC_HANDSHAKE (seq_no = -1)
	hsPayload := make([]byte, 32)
	binary.LittleEndian.PutUint32(hsPayload[0:4], RPCHandshake)
	binary.LittleEndian.PutUint32(hsPayload[4:8], 0) // flags
	// sender_pid (12 bytes): ip, port, pid, utime
	if c4 := localIP.To4(); c4 != nil {
		hsPayload[8], hsPayload[9], hsPayload[10], hsPayload[11] = c4[3], c4[2], c4[1], c4[0]
	}
	binary.LittleEndian.PutUint16(hsPayload[12:14], uint16(localPort))
	binary.LittleEndian.PutUint16(hsPayload[14:16], uint16(os.Getpid()&0xffff))
	binary.LittleEndian.PutUint32(hsPayload[16:20], uint32(clientTS))
	// peer_pid (12 bytes): remote_ip, remote_port, 0, 0
	if s4 := remoteIP.To4(); s4 != nil {
		hsPayload[20], hsPayload[21], hsPayload[22], hsPayload[23] = s4[3], s4[2], s4[1], s4[0]
	}
	binary.LittleEndian.PutUint16(hsPayload[24:26], uint16(remotePort))

	if err = mc.WritePacket(hsPayload); err != nil {
		return nil, fmt.Errorf("send RPC_HANDSHAKE: %w", err)
	}

	// Step 5: Read encrypted RPC_HANDSHAKE response
	respSeq, respPayload, err := mc.ReadPacket()
	if err != nil {
		return nil, fmt.Errorf("read RPC_HANDSHAKE reply: %w", err)
	}
	if len(respPayload) < 4 {
		err = errors.New("short RPC_HANDSHAKE reply")
		return nil, err
	}
	respType := binary.LittleEndian.Uint32(respPayload[0:4])
	if respType == RPCHandshakeError {
		code := int32(0)
		if len(respPayload) >= 8 {
			code = int32(binary.LittleEndian.Uint32(respPayload[4:8]))
		}
		err = fmt.Errorf("middle proxy handshake error code %d", code)
		return nil, err
	}
	if respType != RPCHandshake || respSeq != -1 {
		err = fmt.Errorf("unexpected handshake reply type=0x%08x seq=%d", respType, respSeq)
		return nil, err
	}

	mc.sendSeq = 0
	mc.recvSeq = 0
	_ = conn.SetDeadline(time.Time{})
	return mc, nil
}

func (m *MiddleConn) Close() error {
	return m.conn.Close()
}

// WriteProxyReq wraps an MTProto client frame inside RPC_PROXY_REQ (with optional AD tag for sponsor channel).
func (m *MiddleConn) WriteProxyReq(extConnID int64, clientAddr *net.TCPAddr, protoTag uint32, adTag []byte, mtprotoPayload []byte) error {
	var buf bytes.Buffer
	flags := FlagMTFront | FlagExtMode2
	switch protoTag {
	case ProtoTagAbridged:
		flags |= FlagCompact
	case ProtoTagIntermediate:
		flags |= FlagMedium
	case ProtoTagPaddedIntermediate:
		flags |= FlagMedium | FlagPad
	default:
		flags |= FlagMedium
	}
	// Set FlagNotEncrypted (0x02) ONLY for unencrypted MTProto handshake messages (auth_key_id == 0).
	if len(mtprotoPayload) >= 8 && bytes.Equal(mtprotoPayload[0:8], make([]byte, 8)) {
		flags |= FlagNotEncrypted
	}
	hasAdTag := len(adTag) == 16
	if hasAdTag {
		flags |= FlagHasExtra
	}

	_ = binary.Write(&buf, binary.LittleEndian, RPCProxyReq)
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, extConnID)

	var cIP [16]byte
	cPort := int32(0)
	if clientAddr != nil {
		copy(cIP[:], clientAddr.IP.To16())
		cPort = int32(clientAddr.Port)
	}
	buf.Write(cIP[:])
	_ = binary.Write(&buf, binary.LittleEndian, cPort)

	var ourIP [16]byte
	if m.localIP != nil {
		copy(ourIP[:], m.localIP.To16())
	}
	buf.Write(ourIP[:])
	_ = binary.Write(&buf, binary.LittleEndian, int32(m.localPort))

	if hasAdTag {
		// Per mtproto-proxy.c: tl_store_int(TL_PROXY_TAG); tl_store_string(proxy_tag, 16);
		// TL string of 16 bytes = 1-byte len (0x10) + 16-byte tag + 3 zero pad bytes = 20 bytes.
		// Total extra_bytes = 4 (TL_PROXY_TAG) + 20 = 24 bytes.
		_ = binary.Write(&buf, binary.LittleEndian, uint32(24))
		_ = binary.Write(&buf, binary.LittleEndian, TLProxyTag)
		buf.WriteByte(16)
		buf.Write(adTag)
		buf.Write([]byte{0, 0, 0})
	}

	buf.Write(mtprotoPayload)
	// Align payload to 4 bytes
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	return m.WritePacket(buf.Bytes())
}

// WriteCloseExt notifies the middle proxy that the external client closed the connection.
func (m *MiddleConn) WriteCloseExt(extConnID int64) error {
	pkt := make([]byte, 12)
	binary.LittleEndian.PutUint32(pkt[0:4], RPCCloseExt)
	binary.LittleEndian.PutUint64(pkt[4:12], uint64(extConnID))
	return m.WritePacket(pkt)
}

// WritePacket frames and encrypts an RPC packet with continuous AES-256-CBC state.
func (m *MiddleConn) WritePacket(payload []byte) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	raw := encodeRPCPacket(m.sendSeq, payload)
	m.sendSeq++
	// Per net-tcp-rpc-common.c: pad to 16-byte AES block boundary using 4-byte LE uint32(4).
	for len(raw)%16 != 0 {
		raw = append(raw, 0x04, 0x00, 0x00, 0x00)
	}
	enc := make([]byte, len(raw))
	mode := cipher.NewCBCEncrypter(m.encBlock, m.encIV[:])
	mode.CryptBlocks(enc, raw)
	copy(m.encIV[:], enc[len(enc)-16:])
	_, err := m.conn.Write(enc)
	return err
}

// ReadPacket decrypts and validates the next RPC packet from the middle proxy.
func (m *MiddleConn) ReadPacket() (int32, []byte, error) {
	readMore := func() error {
		var tmp [4096]byte
		n, err := m.conn.Read(tmp[:])
		if n > 0 {
			aligned := (n / 16) * 16
			if aligned < n {
				// Read the remainder of the current 16-byte AES block
				need := 16 - (n - aligned)
				tail := make([]byte, need)
				if _, rerr := io.ReadFull(m.conn, tail); rerr != nil {
					return rerr
				}
				full := append(tmp[:n], tail...)
				dec := make([]byte, len(full))
				mode := cipher.NewCBCDecrypter(m.decBlock, m.decIV[:])
				mode.CryptBlocks(dec, full)
				copy(m.decIV[:], full[len(full)-16:])
				m.decBuf = append(m.decBuf, dec...)
			} else {
				dec := make([]byte, n)
				mode := cipher.NewCBCDecrypter(m.decBlock, m.decIV[:])
				mode.CryptBlocks(dec, tmp[:n])
				copy(m.decIV[:], tmp[n-16:n])
				m.decBuf = append(m.decBuf, dec...)
			}
		}
		return err
	}

	for {
		if len(m.decBuf) < 4 {
			if err := readMore(); err != nil {
				return 0, nil, err
			}
			continue
		}
		pktLen := int(binary.LittleEndian.Uint32(m.decBuf[0:4]))
		// Per net-tcp-rpc-client.c: uint32(4) is an AES block alignment padding word.
		if pktLen == 4 {
			m.decBuf = m.decBuf[4:]
			continue
		}
		if pktLen < 12 || pktLen > 16*1024*1024 || pktLen%4 != 0 {
			return 0, nil, fmt.Errorf("invalid middle proxy RPC packet length: %d", pktLen)
		}
		for len(m.decBuf) < pktLen {
			if err := readMore(); err != nil {
				return 0, nil, err
			}
		}
		pkt := make([]byte, pktLen)
		copy(pkt, m.decBuf[:pktLen])
		m.decBuf = m.decBuf[pktLen:]

		expectedCRC := binary.LittleEndian.Uint32(pkt[pktLen-4:])
		gotCRC := crc32.ChecksumIEEE(pkt[:pktLen-4])
		if expectedCRC != gotCRC {
			return 0, nil, errors.New("middle proxy RPC CRC32 mismatch")
		}
		seq := int32(binary.LittleEndian.Uint32(pkt[4:8]))
		payload := pkt[8 : pktLen-4]
		return seq, payload, nil
	}
}

func encodeRPCPacket(seqNo int32, payload []byte) []byte {
	total := 4 + 4 + len(payload) + 4
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(seqNo))
	copy(buf[8:8+len(payload)], payload)
	crc := crc32.ChecksumIEEE(buf[:total-4])
	binary.LittleEndian.PutUint32(buf[total-4:], crc)
	return buf
}

func writePlainRPC(w io.Writer, seqNo int32, payload []byte) error {
	pkt := encodeRPCPacket(seqNo, payload)
	_, err := w.Write(pkt)
	return err
}

func readPlainRPC(r io.Reader) (int32, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	pktLen := int(binary.LittleEndian.Uint32(lenBuf[:]))
	if pktLen < 12 || pktLen > 1024*1024 || pktLen%4 != 0 {
		return 0, nil, fmt.Errorf("invalid plain RPC packet length: %d", pktLen)
	}
	rest := make([]byte, pktLen-4)
	if _, err := io.ReadFull(r, rest); err != nil {
		return 0, nil, err
	}
	full := make([]byte, pktLen)
	copy(full[0:4], lenBuf[:])
	copy(full[4:], rest)
	expectedCRC := binary.LittleEndian.Uint32(full[pktLen-4:])
	gotCRC := crc32.ChecksumIEEE(full[:pktLen-4])
	if expectedCRC != gotCRC {
		return 0, nil, errors.New("plain RPC CRC32 mismatch")
	}
	seq := int32(binary.LittleEndian.Uint32(full[4:8]))
	return seq, full[8 : pktLen-4], nil
}
