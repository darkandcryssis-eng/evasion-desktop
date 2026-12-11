package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/fitting-1c/evasion/internal/tlsfake"
)

// initialDatagramSize — размер клиентской датаграммы Initial: минимум по
// RFC 9000 (раздел 14.1), ровно столько шлют браузеры.
const initialDatagramSize = 1200

// BuildClientInitial собирает настоящую клиентскую датаграмму QUIC v1 Initial с
// ClientHello для имени sni.
func BuildClientInitial(sni string, dcid []byte) ([]byte, bool) {
	return BuildClientInitialForVersion(Version1, sni, dcid)
}

// BuildClientInitialV2 собирает настоящую клиентскую датаграмму QUIC v2 Initial
// (RFC 9369) с ClientHello для имени sni.
func BuildClientInitialV2(sni string, dcid []byte) ([]byte, bool) {
	return BuildClientInitialForVersion(Version2, sni, dcid)
}

// BuildClientInitialForVersion собирает клиентскую датаграмму Initial для
// заданной версии QUIC (Version1 или Version2) с ClientHello для имени sni.
func BuildClientInitialForVersion(version uint32, sni string, dcid []byte) ([]byte, bool) {
	if len(dcid) < 8 || len(dcid) > 20 {
		return nil, false
	}
	if version != Version1 && version != Version2 {
		return nil, false
	}
	const pnLen = 4
	header := []byte{
		initialFirstByte(version, pnLen),
		byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version),
		byte(len(dcid)),
	}
	header = append(header, dcid...)
	header = append(header, 0x00) // SCID пуст
	header = append(header, 0x00) // токена нет
	// Поле длины — двухбайтовый varint: номер пакета + тело + метка AEAD.
	bodyLen := initialDatagramSize - len(header) - 2 - pnLen - 16
	hello, ok := tlsfake.FreshQUICClientHello(sni, bodyLen-4)
	if !ok {
		return nil, false
	}
	crypto := []byte{frameCrypto, 0x00}
	crypto = binary.BigEndian.AppendUint16(crypto, 0x4000|uint16(len(hello)))
	if len(hello) >= 0x4000 || len(crypto)+len(hello) > bodyLen {
		return nil, false
	}
	plaintext := make([]byte, bodyLen) // хвост — кадры PADDING (нули)
	copy(plaintext, crypto)
	copy(plaintext[len(crypto):], hello)

	header = binary.BigEndian.AppendUint16(header, 0x4000|uint16(pnLen+bodyLen+16))
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0) // номер пакета 0

	key, iv, hp, ok := deriveClientKeysForVersion(dcid, version)
	if !ok {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	// Номер пакета 0: nonce равен iv.
	out := aead.Seal(header, iv, plaintext, header)

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	var mask [aes.BlockSize]byte
	hpBlock.Encrypt(mask[:], out[pnOffset+4:pnOffset+4+aes.BlockSize])
	out[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		out[pnOffset+i] ^= mask[1+i]
	}
	return out, len(out) == initialDatagramSize
}
