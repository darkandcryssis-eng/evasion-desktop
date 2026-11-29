package dnsfix

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
)

var errNotQuery = errors.New("dnsfix: не DNS-запрос по UDP")

// Query — DNS-запрос, вынутый из исходящего IP-пакета.
type Query struct {
	Question Question
	Payload  []byte // DNS-сообщение (срез исходного пакета)
	packet   []byte
	ipv6     bool
	ipLen    int // длина IP-заголовка
}

// ParsePacket разбирает исходящий IPv4/IPv6-пакет с UDP-запросом на порт 53.
func ParsePacket(pkt []byte) (Query, error) {
	if len(pkt) < 1 {
		return Query{}, errNotQuery
	}
	var ipLen int
	ipv6 := false
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return Query{}, errNotQuery
		}
		ipLen = int(pkt[0]&0x0F) * 4
		if ipLen < 20 || pkt[9] != 17 || len(pkt) < ipLen+8 || binary.BigEndian.Uint16(pkt[6:])&0x3FFF != 0 { // фрагменты не трогаем
			return Query{}, errNotQuery
		}
	case 6:
		if len(pkt) < 48 || pkt[6] != 17 { // заголовки расширения не разбираем
			return Query{}, errNotQuery
		}
		ipLen, ipv6 = 40, true
	default:
		return Query{}, errNotQuery
	}
	udp := pkt[ipLen:]
	if binary.BigEndian.Uint16(udp[2:]) != 53 {
		return Query{}, errNotQuery
	}
	size := int(binary.BigEndian.Uint16(udp[4:]))
	if size < 8 || size > len(udp) {
		return Query{}, errNotQuery
	}
	payload := udp[8:size]
	q, err := ParseQuery(payload)
	if err != nil {
		return Query{}, err
	}
	return Query{Question: q, Payload: payload, packet: pkt, ipv6: ipv6, ipLen: ipLen}, nil
}

// Reply собирает входящий пакет с ответом answer: адреса и порты запроса
// меняются местами, контрольные суммы пересчитываются.
func (q Query) Reply(answer []byte) []byte {
	udpLen := 8 + len(answer)
	if q.ipv6 {
		out := make([]byte, 40+udpLen)
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:], uint16(udpLen))
		out[6], out[7] = 17, 64
		copy(out[8:24], q.packet[24:40]) // источник ответа — сервер, которого спрашивали
		copy(out[24:40], q.packet[8:24]) // получатель — тот, кто спрашивал
		fillUDP(out[40:], q.packet[q.ipLen:], answer, pseudoIPv6(out[8:24], out[24:40], udpLen))
		return out
	}
	out := make([]byte, 20+udpLen)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:], uint16(20+udpLen))
	binary.BigEndian.PutUint16(out[4:], uint16(rand.N(1<<16)))
	out[8], out[9] = 64, 17
	copy(out[12:16], q.packet[16:20])
	copy(out[16:20], q.packet[12:16])
	binary.BigEndian.PutUint16(out[10:], checksum(out[:20], 0))
	fillUDP(out[20:], q.packet[q.ipLen:], answer, pseudoIPv4(out[12:16], out[16:20], udpLen))
	return out
}

func fillUDP(out, reqUDP, answer []byte, pseudo uint32) {
	copy(out[0:2], reqUDP[2:4]) // порт 53
	copy(out[2:4], reqUDP[0:2]) // эфемерный порт клиента
	binary.BigEndian.PutUint16(out[4:], uint16(len(out)))
	copy(out[8:], answer)
	sum := checksum(out, pseudo)
	if sum == 0 {
		sum = 0xFFFF
	}
	binary.BigEndian.PutUint16(out[6:], sum)
}

func pseudoIPv4(src, dst []byte, l4Len int) uint32 {
	s := sum16(src, 0)
	s = sum16(dst, s)
	return s + 17 + uint32(l4Len)
}

func pseudoIPv6(src, dst []byte, l4Len int) uint32 {
	s := sum16(src, 0)
	s = sum16(dst, s)
	return s + uint32(l4Len) + 17
}

func sum16(b []byte, s uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func checksum(b []byte, pseudo uint32) uint16 {
	s := sum16(b, pseudo)
	for s>>16 != 0 {
		s = s&0xFFFF + s>>16
	}
	return ^uint16(s)
}
