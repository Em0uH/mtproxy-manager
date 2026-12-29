package mtproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ObfuscatedHeaderSize is the fixed 64-byte MTProto obfuscated2 handshake header.
const ObfuscatedHeaderSize = 64

// ObfuscatedSession holds the derived client-facing AES-256-CTR streams and metadata.
type ObfuscatedSession struct {
	DC          int
	ProtoTag    uint32
	ClientRead  cipher.Stream // decrypts bytes from client
	ClientWrite cipher.Stream // encrypts bytes to client
}

// ParseClientObfuscated2 reads and validates the 64-byte obfuscated2 header from a Telegram client.
func ParseClientObfuscated2(r io.Reader, secretKey [16]byte) (*ObfuscatedSession, error) {
	var hdr [ObfuscatedHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read obfuscated2 header: %w", err)
	}
	return ParseClientObfuscated2Bytes(hdr, secretKey)
}

// ParseClientObfuscated2Bytes validates a 64-byte header using the bare 16-byte MTProto secret key.
func ParseClientObfuscated2Bytes(hdr [ObfuscatedHeaderSize]byte, secretKey [16]byte) (*ObfuscatedSession, error) {
	// Reverse bytes 8..56 for the server->client (write) stream key+iv derivation.
	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = hdr[55-i]
	}

	readHash := sha256.New()
	readHash.Write(hdr[8:40])
	readHash.Write(secretKey[:])
	readKey := readHash.Sum(nil)
	readIV := hdr[40:56]

	writeHash := sha256.New()
	writeHash.Write(rev[0:32])
	writeHash.Write(secretKey[:])
	writeKey := writeHash.Sum(nil)
	writeIV := rev[32:48]

	decBlock, err := aes.NewCipher(readKey)
	if err != nil {
		return nil, err
	}
	encBlock, err := aes.NewCipher(writeKey)
	if err != nil {
		return nil, err
	}

	decStream := cipher.NewCTR(decBlock, readIV)
	encStream := cipher.NewCTR(encBlock, writeIV)

	// Decrypt the full 64-byte header in place to advance the CTR stream to byte 64 and inspect bytes 56..62.
	var decrypted [ObfuscatedHeaderSize]byte
	decStream.XORKeyStream(decrypted[:], hdr[:])

	protoTag := binary.LittleEndian.Uint32(decrypted[56:60])
	switch protoTag {
	case ProtoTagAbridged, ProtoTagIntermediate, ProtoTagPaddedIntermediate:
	default:
		return nil, fmt.Errorf("invalid MTProto transport tag: 0x%08x (wrong secret?)", protoTag)
	}

	dc := int(int16(binary.LittleEndian.Uint16(decrypted[60:62])))
	return &ObfuscatedSession{
		DC:          dc,
		ProtoTag:    protoTag,
		ClientRead:  decStream,
		ClientWrite: encStream,
	}, nil
}

// ServerObfuscatedHeader builds a valid 64-byte obfuscated2 header for direct-to-DC connections (no secret mixing).
func ServerObfuscatedHeader(protoTag uint32, dc int) (raw [ObfuscatedHeaderSize]byte, encStream, decStream cipher.Stream, err error) {
	for {
		if _, err = rand.Read(raw[:]); err != nil {
			return raw, nil, nil, err
		}
		if raw[0] == 0xef {
			continue
		}
		first4 := binary.LittleEndian.Uint32(raw[0:4])
		if first4 == 0x44414548 || first4 == 0x54534f50 || first4 == 0x20544547 || first4 == 0x4954504f || first4 == 0xdddddddd || first4 == 0xeeeeeeee {
			continue
		}
		second4 := binary.LittleEndian.Uint32(raw[4:8])
		if second4 == 0 {
			continue
		}
		break
	}

	binary.LittleEndian.PutUint32(raw[56:60], protoTag)
	binary.LittleEndian.PutUint16(raw[60:62], uint16(int16(dc)))

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = raw[55-i]
	}

	encKey := raw[8:40]
	encIV := raw[40:56]
	decKey := rev[0:32]
	decIV := rev[32:48]

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return raw, nil, nil, err
	}
	decBlock, err := aes.NewCipher(decKey)
	if err != nil {
		return raw, nil, nil, err
	}

	encStream = cipher.NewCTR(encBlock, encIV)
	decStream = cipher.NewCTR(decBlock, decIV)

	// Encrypt bytes 56..64 while leaving 0..56 plaintext (advance encStream across all 64 bytes).
	var encFull [ObfuscatedHeaderSize]byte
	encStream.XORKeyStream(encFull[:], raw[:])
	copy(raw[56:64], encFull[56:64])
	return raw, encStream, decStream, nil
}

// ClientObfuscatedHeader builds a client-side obfuscated2 header (used in end-to-end tests).
func ClientObfuscatedHeader(protoTag uint32, dc int, secretKey [16]byte) (raw [ObfuscatedHeaderSize]byte, encStream, decStream cipher.Stream, err error) {
	for {
		if _, err = rand.Read(raw[:]); err != nil {
			return raw, nil, nil, err
		}
		if raw[0] == 0xef {
			continue
		}
		second4 := binary.LittleEndian.Uint32(raw[4:8])
		if second4 == 0 {
			continue
		}
		break
	}
	binary.LittleEndian.PutUint32(raw[56:60], protoTag)
	binary.LittleEndian.PutUint16(raw[60:62], uint16(int16(dc)))

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = raw[55-i]
	}

	encHash := sha256.New()
	encHash.Write(raw[8:40])
	encHash.Write(secretKey[:])
	encKey := encHash.Sum(nil)
	encIV := raw[40:56]

	decHash := sha256.New()
	decHash.Write(rev[0:32])
	decHash.Write(secretKey[:])
	decKey := decHash.Sum(nil)
	decIV := rev[32:48]

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return raw, nil, nil, err
	}
	decBlock, err := aes.NewCipher(decKey)
	if err != nil {
		return raw, nil, nil, err
	}

	encStream = cipher.NewCTR(encBlock, encIV)
	decStream = cipher.NewCTR(decBlock, decIV)

	var encFull [ObfuscatedHeaderSize]byte
	encStream.XORKeyStream(encFull[:], raw[:])
	copy(raw[56:64], encFull[56:64])
	return raw, encStream, decStream, nil
}

// StreamConn wraps an io.ReadWriter with AES-256-CTR read/write streams.
type StreamConn struct {
	rw  io.ReadWriter
	dec cipher.Stream
	enc cipher.Stream
}

func NewStreamConn(rw io.ReadWriter, dec, enc cipher.Stream) *StreamConn {
	return &StreamConn{rw: rw, dec: dec, enc: enc}
}

func (s *StreamConn) Read(p []byte) (int, error) {
	n, err := s.rw.Read(p)
	if n > 0 && s.dec != nil {
		s.dec.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (s *StreamConn) Write(p []byte) (int, error) {
	if s.enc == nil {
		return s.rw.Write(p)
	}
	buf := make([]byte, len(p))
	s.enc.XORKeyStream(buf, p)
	return s.rw.Write(buf)
}

// ReadMTProtoFrame reads a single unframed MTProto message payload according to protoTag.
// Used when translating client obfuscated2 frames into MiddleProxy RPC packets.
func ReadMTProtoFrame(r io.Reader, protoTag uint32) ([]byte, error) {
	switch protoTag {
	case ProtoTagAbridged:
		var first [1]byte
		if _, err := io.ReadFull(r, first[:]); err != nil {
			return nil, err
		}
		wordLen := int(first[0])
		if wordLen == 0x7f {
			var b3 [3]byte
			if _, err := io.ReadFull(r, b3[:]); err != nil {
				return nil, err
			}
			wordLen = int(b3[0]) | (int(b3[1]) << 8) | (int(b3[2]) << 16)
		}
		n := wordLen * 4
		if n <= 0 || n > 16*1024*1024 {
			return nil, fmt.Errorf("invalid abridged frame length: %d", n)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		return payload, nil

	case ProtoTagIntermediate, ProtoTagPaddedIntermediate:
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		rawLen := binary.LittleEndian.Uint32(lenBuf[:])
		// Bit 31 is the MTProto quickack flag; mask it before reading payload length.
		n := int(rawLen & 0x7fffffff)
		if n <= 0 || n > 16*1024*1024 {
			return nil, fmt.Errorf("invalid intermediate frame length: %d", n)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		if protoTag == ProtoTagPaddedIntermediate {
			// Strip trailing random padding (0..3 bytes) so length is divisible by 4.
			rem := len(payload) % 4
			if rem != 0 {
				payload = payload[:len(payload)-rem]
			}
		}
		return payload, nil
	default:
		return nil, errors.New("unsupported protoTag")
	}
}

// WriteMTProtoFrame writes a single MTProto message payload according to protoTag.
func WriteMTProtoFrame(w io.Writer, protoTag uint32, payload []byte) error {
	switch protoTag {
	case ProtoTagAbridged:
		words := len(payload) / 4
		if words < 0x7f {
			hdr := []byte{byte(words)}
			if _, err := w.Write(hdr); err != nil {
				return err
			}
		} else {
			hdr := []byte{0x7f, byte(words), byte(words >> 8), byte(words >> 16)}
			if _, err := w.Write(hdr); err != nil {
				return err
			}
		}
		_, err := w.Write(payload)
		return err

	case ProtoTagIntermediate, ProtoTagPaddedIntermediate:
		out := payload
		var hdr [4]byte
		binary.LittleEndian.PutUint32(hdr[:], uint32(len(out)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		_, err := w.Write(out)
		return err
	default:
		return errors.New("unsupported protoTag")
	}
}
