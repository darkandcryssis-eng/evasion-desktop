package tlsfake

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"math/big"
)

const (
	x25519       = int(tls.X25519)
	x25519MLKEM  = int(tls.X25519MLKEM768)
	hybridLength = mlkem.EncapsulationKeySize768 + 32
	paddingType  = 21
)

var fakeCipherSuites = []uint16{
	0x1301, 0x1302, 0x1303,
	0xc02b, 0xc02f, 0xc02c, 0xc030,
	0xcca9, 0xcca8, 0xc013, 0xc014,
	0x009c, 0x009d, 0x002f, 0x0035,
}

// FreshGoogleClientHello returns a compact, randomized ClientHello.
func FreshGoogleClientHello() []byte {
	b, _ := FreshClientHello("www.google.com", 384, false)
	return b
}

// FreshClientHello builds a TLS record within maxSize. A cover targets the
// upper end of that budget, without padding to the same length every time.
func FreshClientHello(sni string, maxSize int, cover bool) ([]byte, bool) {
	return freshHello(sni, maxSize, cover, false)
}

// FreshQUICClientHello returns a TLS handshake message, not a TLS record.
func FreshQUICClientHello(sni string, maxSize int) ([]byte, bool) {
	return freshHello(sni, maxSize, false, true)
}

func MinFreshCoverSize(sni string) int {
	return len(helloBody(sni, false, false, false)) + 9
}

func randomBelow(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

func freshHello(sni string, maxSize int, cover, quic bool) ([]byte, bool) {
	maxSize = min(maxSize, 16384)
	if len(sni) > maxSize {
		return nil, false
	}
	overhead := 9
	if quic {
		overhead = 4
	}
	pq := len(helloBody(sni, true, quic, false))+overhead <= maxSize
	body := helloBody(sni, pq, quic, true)
	bare := len(body) + overhead
	if bare > maxSize {
		return nil, false
	}
	var padding []byte
	if room := maxSize - bare - 4; room >= 0 {
		if cover {
			padding = tlsExtension(paddingType, make([]byte, room-randomBelow(min(64, room+1))))
		} else if n := randomBelow(min(64, room+2)); n > 0 {
			padding = tlsExtension(paddingType, make([]byte, n-1))
		}
	}
	body = append(body, padding...)
	i := helloExtensionsOffset(body)
	copy(body[i-2:i], u16(len(body)-i))
	message := append(append([]byte{1}, u24(len(body))...), body...)
	if quic {
		return message, true
	}
	return append(append([]byte{0x16, 0x03, 0x01}, u16(len(message))...), message...), true
}

func helloExtensionsOffset(body []byte) int {
	i := 35 + int(body[34])
	i += 2 + (int(body[i])<<8 | int(body[i+1]))
	return i + 1 + int(body[i]) + 2
}

func helloBody(sni string, pq, quic, fresh bool) []byte {
	var grease [5]int
	if fresh {
		for i := range grease {
			grease[i] = 0x0a0a + 0x1010*randomBelow(16)
		}
		for grease[4] == grease[3] {
			grease[4] = 0x0a0a + 0x1010*randomBelow(16)
		}
	}

	var extensions [][]byte
	add := func(typ int, data []byte) { extensions = append(extensions, tlsExtension(typ, data)) }
	if sni != "" {
		entry := append(append([]byte{0}, u16(len(sni))...), sni...)
		add(0, append(u16(len(entry)), entry...))
	}
	groups := concatU16(x25519MLKEM, grease[1], x25519, 0x0017, 0x0018)
	add(10, append(u16(len(groups)), groups...))
	sigs := concatU16(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
	add(13, append(u16(len(sigs)), sigs...))
	alpn := []byte("\x02h2\x08http/1.1")
	versions := concatU16(grease[2], 0x0304, 0x0303)
	if quic {
		alpn = []byte("\x02h3")
		versions = versions[:4]
		add(57, []byte{0x0f, 0x00}) // initial_source_connection_id: empty SCID
	} else if !pq {
		add(23, nil)           // extended_master_secret
		add(0xff01, []byte{0}) // renegotiation_info
		add(11, []byte{1, 0})  // ec_point_formats
	}
	add(16, append(u16(len(alpn)), alpn...))
	add(43, append([]byte{byte(len(versions))}, versions...))
	add(45, []byte{1, 1}) // psk_dhe_ke
	if !pq {
		add(27, []byte{2, 0, 2}) // brotli certificate compression
		add(5, []byte{1, 0, 0, 0, 0})
		add(18, nil)
	}

	greaseShare := append(u16(grease[1]), 0, 1, 0)
	var shares []byte
	xkey := make([]byte, 32)
	if fresh {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		xkey = key.PublicKey().Bytes()
		_, _ = rand.Read(greaseShare[4:5])
	}
	if pq {
		hybrid := make([]byte, hybridLength)
		if fresh {
			key, err := mlkem.GenerateKey768()
			if err != nil {
				panic(err)
			}
			copy(hybrid, key.EncapsulationKey().Bytes())
			copy(hybrid[mlkem.EncapsulationKeySize768:], xkey)
		}
		shares = append(shares, concatU16(x25519MLKEM, len(hybrid))...)
		shares = append(shares, hybrid...)
	}
	shares = append(shares, greaseShare...)
	if !pq {
		shares = append(shares, concatU16(x25519, len(xkey))...)
		shares = append(shares, xkey...)
	}
	add(51, append(u16(len(shares)), shares...))

	if fresh {
		for i := len(extensions) - 1; i > 0; i-- {
			j := randomBelow(i + 1)
			extensions[i], extensions[j] = extensions[j], extensions[i]
		}
	}
	ext := tlsExtension(grease[3], nil)
	for _, e := range extensions {
		ext = append(ext, e...)
	}
	ext = append(ext, tlsExtension(grease[4], []byte{0})...)

	body := make([]byte, 35)
	body[0], body[1] = 3, 3
	if !quic && !pq {
		body[34] = 32
		body = append(body, make([]byte, 32)...)
	}
	if fresh {
		_, _ = rand.Read(body[2:34])
		_, _ = rand.Read(body[35:])
	}
	ciphers := concatU16(grease[0], 0x1301, 0x1302, 0x1303)
	if !quic && !pq {
		for _, c := range fakeCipherSuites[3:] {
			ciphers = append(ciphers, u16(int(c))...)
		}
	}
	body = append(body, u16(len(ciphers))...)
	body = append(body, ciphers...)
	body = append(body, 1, 0)
	body = append(body, u16(len(ext))...)
	return append(body, ext...)
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func u24(v int) []byte { return []byte{byte(v >> 16), byte(v >> 8), byte(v)} }

func concatU16(vs ...int) []byte {
	out := make([]byte, 0, 2*len(vs))
	for _, v := range vs {
		out = append(out, u16(v)...)
	}
	return out
}

func tlsExtension(typ int, data []byte) []byte {
	out := make([]byte, 0, 4+len(data))
	out = append(out, u16(typ)...)
	out = append(out, u16(len(data))...)
	return append(out, data...)
}
