package tgproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	tlsRecordHandshake       = 0x16
	tlsRecordChangeCipher    = 0x14
	tlsRecordApplicationData = 0x17
	tlsMaxRecordPayload      = 16384
	fakeTLSMaxSkewSeconds    = 1200
)

// FakeTLSSecret formats a Telegram MTProto FakeTLS ("ee") proxy secret from a
// 16-byte hex secret and a masking SNI domain (e.g. "web.telegram.org").
func FakeTLSSecret(secretHex, domain string) string {
	if secretHex == "" || domain == "" {
		return ""
	}
	return "ee" + secretHex + hex.EncodeToString([]byte(domain))
}

func isFakeTLSHello(peek []byte) bool {
	return len(peek) >= 3 && peek[0] == tlsRecordHandshake && peek[1] == 0x03 && peek[2] == 0x01
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// acceptFakeTLS verifies a Telegram MTProto FakeTLS ClientHello (ee-secret),
// responds with a valid FakeTLS ServerHello + ChangeCipherSpec + ApplicationData
// sequence, and returns a net.Conn that transparently frames MTProto traffic in
// TLS Application Data records.
func acceptFakeTLS(conn net.Conn, first3 []byte, secret []byte, now func() time.Time) (net.Conn, error) {
	if len(secret) != 16 {
		return nil, errors.New("faketls: secret must be 16 bytes")
	}
	if !isFakeTLSHello(first3) {
		return nil, errors.New("faketls: not a TLS ClientHello")
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	recLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if recLen < 43 || recLen > tlsMaxRecordPayload {
		return nil, errors.New("faketls: invalid ClientHello length")
	}
	record := make([]byte, 5+recLen)
	copy(record[:3], first3)
	copy(record[3:5], lenBuf[:])
	if _, err := io.ReadFull(conn, record[5:]); err != nil {
		return nil, err
	}
	// Handshake header starts at offset 5: type=1 (ClientHello), 3-byte len, 2-byte version.
	if record[5] != 0x01 {
		return nil, errors.New("faketls: expected ClientHello handshake")
	}
	clientRandom := make([]byte, 32)
	copy(clientRandom, record[11:43])

	zeroed := append([]byte(nil), record...)
	clear(zeroed[11:43])
	mac := hmac.New(sha256.New, secret)
	mac.Write(zeroed)
	digest := mac.Sum(nil)

	for i := range 28 {
		if digest[i] != clientRandom[i] {
			return nil, errors.New("faketls: invalid ClientHello HMAC")
		}
	}
	var tsBytes [4]byte
	for i := range 4 {
		tsBytes[i] = digest[28+i] ^ clientRandom[28+i]
	}
	ts := int64(binary.LittleEndian.Uint32(tsBytes[:]))
	if now == nil {
		now = time.Now
	}
	skew := now().Unix() - ts
	if skew < -fakeTLSMaxSkewSeconds || skew > fakeTLSMaxSkewSeconds {
		return nil, fmt.Errorf("faketls: ClientHello timestamp out of range (skew=%ds)", skew)
	}

	// Extract session_id from ClientHello (offset 43: 1-byte length + bytes).
	if len(record) < 44 {
		return nil, errors.New("faketls: truncated ClientHello session id")
	}
	sidLen := int(record[43])
	if 44+sidLen > len(record) {
		return nil, errors.New("faketls: invalid ClientHello session id length")
	}
	sessionID := record[44 : 44+sidLen]

	serverPacket, err := buildFakeTLSServerHello(secret, clientRandom, sessionID)
	if err != nil {
		return nil, err
	}
	if _, err := writeAll(conn, serverPacket); err != nil {
		return nil, err
	}
	return &fakeTLSConn{Conn: conn}, nil
}

func buildFakeTLSServerHello(secret, clientRandom, sessionID []byte) ([]byte, error) {
	// ServerHello body:
	//   legacy_version (2): 0x03 0x03
	//   server_random (32): placeholder zeros, filled with HMAC
	//   legacy_session_id_echo (1 + len(sessionID))
	//   cipher_suite (2): 0x13 0x01 (TLS_AES_128_GCM_SHA256)
	//   legacy_compression_method (1): 0x00
	//   extensions (2-byte len + supported_versions(0x002b) + key_share(0x0033))
	keyShare := make([]byte, 32)
	if _, err := rand.Read(keyShare); err != nil {
		return nil, err
	}
	var ext bytes.Buffer
	// supported_versions: TLS 1.3 (0x0304)
	ext.Write([]byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
	// key_share: x25519 (0x001d) + 32-byte key
	ext.Write([]byte{0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20})
	ext.Write(keyShare)

	var shBody bytes.Buffer
	shBody.Write([]byte{0x03, 0x03})
	shBody.Write(make([]byte, 32)) // server_random placeholder
	shBody.WriteByte(byte(len(sessionID)))
	shBody.Write(sessionID)
	shBody.Write([]byte{0x13, 0x01, 0x00})
	_ = binary.Write(&shBody, binary.BigEndian, uint16(ext.Len()))
	shBody.Write(ext.Bytes())

	// Handshake header: ServerHello (0x02) + 3-byte length
	hsLen := shBody.Len()
	var shRecord bytes.Buffer
	shRecord.Write([]byte{tlsRecordHandshake, 0x03, 0x03})
	_ = binary.Write(&shRecord, binary.BigEndian, uint16(4+hsLen))
	shRecord.Write([]byte{0x02, byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	shRecord.Write(shBody.Bytes())

	// ChangeCipherSpec + fake encrypted application data
	ccs := []byte{tlsRecordChangeCipher, 0x03, 0x03, 0x00, 0x01, 0x01}
	fakePayload := make([]byte, 64)
	if _, err := rand.Read(fakePayload); err != nil {
		return nil, err
	}
	var appData bytes.Buffer
	appData.Write([]byte{tlsRecordApplicationData, 0x03, 0x03})
	_ = binary.Write(&appData, binary.BigEndian, uint16(len(fakePayload)))
	appData.Write(fakePayload)

	var full bytes.Buffer
	full.Write(shRecord.Bytes())
	full.Write(ccs)
	full.Write(appData.Bytes())
	out := full.Bytes()

	mac := hmac.New(sha256.New, secret)
	mac.Write(clientRandom)
	mac.Write(out)
	copy(out[11:43], mac.Sum(nil))
	return out, nil
}

// dialFakeTLS performs the client side of a Telegram MTProto FakeTLS handshake
// and returns a TLS-record-framed net.Conn suitable for MTProto obfuscated2.
func dialFakeTLS(conn net.Conn, secret []byte, sni string, now func() time.Time) (net.Conn, error) {
	if len(secret) != 16 {
		return nil, errors.New("faketls: secret must be 16 bytes")
	}
	if now == nil {
		now = time.Now
	}
	sessionID := make([]byte, 32)
	if _, err := rand.Read(sessionID); err != nil {
		return nil, err
	}
	var ext bytes.Buffer
	if sni != "" {
		// SNI extension (0x0000)
		sniBytes := []byte(sni)
		listLen := 3 + len(sniBytes)
		extLen := 2 + listLen
		ext.Write([]byte{0x00, 0x00})
		_ = binary.Write(&ext, binary.BigEndian, uint16(extLen))
		_ = binary.Write(&ext, binary.BigEndian, uint16(listLen))
		ext.WriteByte(0x00)
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)))
		ext.Write(sniBytes)
	}

	var chBody bytes.Buffer
	chBody.Write([]byte{0x03, 0x03})
	chBody.Write(make([]byte, 32)) // client_random placeholder
	chBody.WriteByte(byte(len(sessionID)))
	chBody.Write(sessionID)
	chBody.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	chBody.Write([]byte{0x01, 0x00})             // compression methods
	_ = binary.Write(&chBody, binary.BigEndian, uint16(ext.Len()))
	chBody.Write(ext.Bytes())

	hsLen := chBody.Len()
	var record bytes.Buffer
	record.Write([]byte{tlsRecordHandshake, 0x03, 0x01})
	_ = binary.Write(&record, binary.BigEndian, uint16(4+hsLen))
	record.Write([]byte{0x01, byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	record.Write(chBody.Bytes())
	ch := record.Bytes()

	mac := hmac.New(sha256.New, secret)
	mac.Write(ch)
	digest := mac.Sum(nil)
	var ts [4]byte
	binary.LittleEndian.PutUint32(ts[:], uint32(now().Unix()))
	for i := range 4 {
		digest[28+i] ^= ts[i]
	}
	copy(ch[11:43], digest)
	clientRandom := append([]byte(nil), ch[11:43]...)

	if _, err := writeAll(conn, ch); err != nil {
		return nil, err
	}

	// Read ServerHello + ChangeCipherSpec + fake ApplicationData and verify HMAC.
	readRecord := func(wantType byte) ([]byte, error) {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, err
		}
		if hdr[0] != wantType {
			return nil, fmt.Errorf("faketls: unexpected record type 0x%02x (want 0x%02x)", hdr[0], wantType)
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n > tlsMaxRecordPayload {
			return nil, errors.New("faketls: server record too large")
		}
		rec := make([]byte, 5+n)
		copy(rec[:5], hdr[:])
		if _, err := io.ReadFull(conn, rec[5:]); err != nil {
			return nil, err
		}
		return rec, nil
	}
	sh, err := readRecord(tlsRecordHandshake)
	if err != nil {
		return nil, err
	}
	if len(sh) < 43 {
		return nil, errors.New("faketls: truncated ServerHello")
	}
	ccs, err := readRecord(tlsRecordChangeCipher)
	if err != nil {
		return nil, err
	}
	app, err := readRecord(tlsRecordApplicationData)
	if err != nil {
		return nil, err
	}
	serverRandom := append([]byte(nil), sh[11:43]...)
	shZero := append([]byte(nil), sh...)
	clear(shZero[11:43])
	verify := hmac.New(sha256.New, secret)
	verify.Write(clientRandom)
	verify.Write(shZero)
	verify.Write(ccs)
	verify.Write(app)
	if !hmac.Equal(serverRandom, verify.Sum(nil)) {
		return nil, errors.New("faketls: invalid ServerHello HMAC")
	}
	// Send client ChangeCipherSpec per FakeTLS spec.
	if _, err := writeAll(conn, []byte{tlsRecordChangeCipher, 0x03, 0x03, 0x00, 0x01, 0x01}); err != nil {
		return nil, err
	}
	return &fakeTLSConn{Conn: conn}, nil
}

// fakeTLSConn wraps a net.Conn with TLS 1.3 Application Data record framing.
type fakeTLSConn struct {
	net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	buf     []byte
}

func (c *fakeTLSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.buf) == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n > tlsMaxRecordPayload {
			return 0, errors.New("faketls: record exceeds max TLS size")
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, payload); err != nil {
			return 0, err
		}
		if hdr[0] == tlsRecordChangeCipher {
			continue
		}
		if hdr[0] != tlsRecordApplicationData {
			return 0, fmt.Errorf("faketls: unexpected TLS record type 0x%02x", hdr[0])
		}
		c.buf = payload
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *fakeTLSConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > tlsMaxRecordPayload {
			chunk = chunk[:tlsMaxRecordPayload]
		}
		var hdr [5]byte
		hdr[0] = tlsRecordApplicationData
		hdr[1] = 0x03
		hdr[2] = 0x03
		binary.BigEndian.PutUint16(hdr[3:5], uint16(len(chunk)))
		if _, err := writeAll(c.Conn, hdr[:]); err != nil {
			return total, err
		}
		if _, err := writeAll(c.Conn, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}
