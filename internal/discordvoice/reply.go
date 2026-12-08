package discordvoice

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/packet"
)

// Ответ IP discovery: тип 0x0002, длина 70, SSRC запроса, внешний адрес
// клиента строкой с нулём в конце (64 байта) и внешний порт.
const (
	discoverySSRCOff = 4
	discoveryAddrOff = 8
	discoveryPortOff = 72
)

// DiscoveryReply собирает ответ на запрос request с внешним адресом addr:port.
func DiscoveryReply(request []byte, addr netip.Addr, port uint16) ([]byte, bool) {
	text := addr.String()
	if !IsIPDiscoveryRequest(request) || !addr.Is4() || len(text) >= discoveryPortOff-discoveryAddrOff {
		return nil, false
	}
	out := make([]byte, discoveryLen)
	binary.BigEndian.PutUint16(out[discoveryTypeOff:], discoveryTypeResp)
	binary.BigEndian.PutUint16(out[discoveryLenOff:], discoveryBodyLen)
	copy(out[discoverySSRCOff:discoveryAddrOff], request[discoverySSRCOff:discoveryAddrOff])
	copy(out[discoveryAddrOff:], text)
	binary.BigEndian.PutUint16(out[discoveryPortOff:], port)
	return out, true
}

// ParseDiscoveryReply достаёт из ответа сервера внешний адрес и порт клиента.
func ParseDiscoveryReply(payload []byte) (netip.Addr, uint16, bool) {
	if !IsIPDiscovery(payload) || IsIPDiscoveryRequest(payload) {
		return netip.Addr{}, 0, false
	}
	text := payload[discoveryAddrOff:discoveryPortOff]
	if end := bytes.IndexByte(text, 0); end >= 0 {
		text = text[:end]
	}
	addr, err := netip.ParseAddr(string(text))
	if err != nil || !addr.Is4() {
		return netip.Addr{}, 0, false
	}
	return addr, binary.BigEndian.Uint16(payload[discoveryPortOff:]), true
}

// BuildLocalReply собирает из исходящего пакета raw встречный пакет с нагрузкой
// payload: адреса и порты переставлены, суммы верные. Только IPv4.
func BuildLocalReply(raw, payload []byte) ([]byte, error) {
	out, err := BuildCover(raw, payload, 64)
	if err != nil {
		return nil, err
	}
	d, err := packet.Dissect(out)
	if err != nil {
		return nil, err
	}
	if _, ok := d.IPv4(out); !ok {
		return nil, errors.New("discordvoice: местный ответ собирается только для IPv4")
	}
	headers := len(out) - len(payload)
	var src, dst [4]byte
	copy(src[:], out[12:16])
	copy(dst[:], out[16:20])
	copy(out[12:16], dst[:])
	copy(out[16:20], src[:])
	udp := out[headers-8:]
	udp[0], udp[1], udp[2], udp[3] = udp[2], udp[3], udp[0], udp[1]
	if !d.RecomputeChecksums(out) {
		return nil, errors.New("discordvoice: не удалось пересчитать суммы местного ответа")
	}
	return out, nil
}
