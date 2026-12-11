package tcpredirect

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/fitting-1c/evasion/internal/tlsparse"
)

const (
	maxPeekBytes   = 16384
	tlsRecordHdr   = 5
	tlsContentHS   = 0x16
	defaultPeekTTL = 2 * time.Second
)

type peekedConn struct {
	net.Conn
	buf []byte
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// PeekClientHelloSNI reads the initial TLS ClientHello (non-destructively) from
// conn, extracts its SNI without terminating or modifying TLS, and returns a
// wrapped net.Conn that replays all read bytes verbatim.
//
// For non-TLS traffic (e.g. plain HTTP or unknown protocol), it returns sni=""
// (or HTTP Host header for plain HTTP requests) with all bytes preserved in the
// returned net.Conn.
func PeekClientHelloSNI(conn net.Conn, timeout time.Duration) (net.Conn, string, error) {
	if timeout <= 0 {
		timeout = defaultPeekTTL
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var collected []byte
	tmp := make([]byte, 4096)

	for len(collected) < maxPeekBytes {
		n, err := conn.Read(tmp)
		if n > 0 {
			collected = append(collected, tmp[:n]...)
		}
		if len(collected) >= tlsRecordHdr {
			if collected[0] != tlsContentHS {
				// Not a TLS handshake record — check if plain HTTP Host header.
				host := peekHTTPHost(collected)
				return &peekedConn{Conn: conn, buf: collected}, host, nil
			}
			// Try parsing right away (works even on partial PQ records if SNI is early).
			if sni := extractSNIFromBytes(collected); sni != "" {
				return &peekedConn{Conn: conn, buf: collected}, sni, nil
			}
			recLen := int(binary.BigEndian.Uint16(collected[3:5]))
			if recLen <= 0 || tlsRecordHdr+recLen <= len(collected) {
				// Full first TLS record received.
				return &peekedConn{Conn: conn, buf: collected}, extractSNIFromBytes(collected), nil
			}
		}
		if err != nil {
			if len(collected) > 0 {
				return &peekedConn{Conn: conn, buf: collected}, extractSNIFromBytes(collected), nil
			}
			if err == io.EOF {
				return conn, "", io.EOF
			}
			return conn, "", err
		}
	}

	return &peekedConn{Conn: conn, buf: collected}, extractSNIFromBytes(collected), nil
}

func extractSNIFromBytes(data []byte) string {
	if ch, err := tlsparse.ParseClientHello(data); err == nil {
		if sni, ok := ch.SNI(data); ok && len(sni) > 0 {
			return normalizeHost(string(sni))
		}
	}
	if sni, ok := tlsparse.ScanSNI(data); ok && len(sni) > 0 {
		return normalizeHost(string(sni))
	}
	return ""
}

// peekHTTPHost extracts the Host header from a plain HTTP/1.x request if present.
func peekHTTPHost(data []byte) string {
	// Quick check for common HTTP methods.
	if !(bytes.HasPrefix(data, []byte("GET ")) ||
		bytes.HasPrefix(data, []byte("POST ")) ||
		bytes.HasPrefix(data, []byte("HEAD ")) ||
		bytes.HasPrefix(data, []byte("OPTIONS ")) ||
		bytes.HasPrefix(data, []byte("PUT ")) ||
		bytes.HasPrefix(data, []byte("DELETE ")) ||
		bytes.HasPrefix(data, []byte("PATCH "))) {
		return ""
	}
	lines := bytes.Split(data, []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		if len(lines[i]) == 0 {
			break
		}
		if len(lines[i]) > 5 && bytes.EqualFold(lines[i][:5], []byte("Host:")) {
			val := string(bytes.TrimSpace(lines[i][5:]))
			if h, _, err := net.SplitHostPort(val); err == nil {
				return normalizeHost(h)
			}
			return normalizeHost(val)
		}
	}
	return ""
}
