package dnsfix

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Типы записей DNS, с которыми работает подмена.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65
	classIN   uint16 = 1
)

var errMalformed = errors.New("dnsfix: повреждённое DNS-сообщение")

// Question — первый (и в запросах приложений единственный) вопрос сообщения.
type Question struct {
	ID    uint16
	Name  string // в нижнем регистре, без завершающей точки
	Type  uint16
	Class uint16
	// RD — клиент просил рекурсию; в ответе флаг повторяется.
	RD bool
	// end — смещение конца секции вопроса в исходном сообщении.
	end int
}

// ParseQuery разбирает запрос: ровно один вопрос, без ответов, QR = 0.
func ParseQuery(msg []byte) (Question, error) {
	if len(msg) < 12 {
		return Question{}, errMalformed
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 != 0 || flags&0x7800 != 0 { // ответ или не стандартный запрос
		return Question{}, errMalformed
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 || binary.BigEndian.Uint16(msg[6:]) != 0 || binary.BigEndian.Uint16(msg[8:]) != 0 {
		return Question{}, errMalformed
	}
	name, off, err := readName(msg, 12)
	if err != nil || off+4 > len(msg) {
		return Question{}, errMalformed
	}
	return Question{
		ID:    binary.BigEndian.Uint16(msg[0:]),
		Name:  name,
		Type:  binary.BigEndian.Uint16(msg[off:]),
		Class: binary.BigEndian.Uint16(msg[off+2:]),
		RD:    flags&0x0100 != 0,
		end:   off + 4,
	}, nil
}

// readName читает имя без сжатия (в вопросе запроса сжатия не бывает).
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		n := int(msg[off])
		off++
		if n == 0 {
			break
		}
		if n > 63 || off+n > len(msg) {
			return "", 0, errMalformed
		}
		total += n + 1
		if total > 255 {
			return "", 0, errMalformed
		}
		labels = append(labels, strings.ToLower(string(msg[off:off+n])))
		off += n
	}
	return strings.Join(labels, "."), off, nil
}

// BuildQuery собирает запрос одного имени — для DoH.
func BuildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	msg := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg, err := appendName(msg, name)
	if err != nil {
		return nil, err
	}
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	return binary.BigEndian.AppendUint16(msg, classIN), nil
}

func appendName(msg []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, errMalformed
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errMalformed
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	return append(msg, 0), nil
}

// BuildResponse собирает ответ на запрос query: вопрос повторяется как есть,
// в ответы идут адреса подходящего семейства (A — IPv4, AAAA — IPv6). На
// прочие типы (HTTPS и др.) — успешный пустой ответ: так приложение не получит
// отказ провайдера и спросит A/AAAA.
func BuildResponse(query []byte, q Question, addrs []netip.Addr, ttl uint32) []byte {
	var answers []netip.Addr
	for _, a := range addrs {
		switch {
		case q.Type == TypeA && a.Is4():
			answers = append(answers, a)
		case q.Type == TypeAAAA && a.Is6() && !a.Is4In6():
			answers = append(answers, a)
		}
	}
	msg := make([]byte, q.end, q.end+len(answers)*28)
	copy(msg, query[:q.end])
	flags := uint16(0x8000 | 0x0080) // QR, RA; RCODE = 0
	if q.RD {
		flags |= 0x0100
	}
	binary.BigEndian.PutUint16(msg[2:], flags)
	binary.BigEndian.PutUint16(msg[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(msg[8:], 0)
	binary.BigEndian.PutUint16(msg[10:], 0)
	for _, a := range answers {
		msg = append(msg, 0xC0, 0x0C) // указатель на имя в вопросе
		msg = binary.BigEndian.AppendUint16(msg, q.Type)
		msg = binary.BigEndian.AppendUint16(msg, classIN)
		msg = binary.BigEndian.AppendUint32(msg, ttl)
		raw := a.AsSlice()
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(raw)))
		msg = append(msg, raw...)
	}
	return msg
}

// ParseAnswers достаёт адреса A/AAAA из ответа DoH (цепочка CNAME пропускается:
// резолвер кладёт конечные адреса в тот же ответ) и наименьший TTL.
func ParseAnswers(msg []byte) ([]netip.Addr, uint32, error) {
	if len(msg) < 12 {
		return nil, 0, errMalformed
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return nil, 0, errMalformed
	}
	if rcode := flags & 0x000F; rcode != 0 {
		return nil, 0, nil // NXDOMAIN и пр.: адресов нет
	}
	qd, an := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for range qd {
		var err error
		if off, err = skipName(msg, off); err != nil || off+4 > len(msg) {
			return nil, 0, errMalformed
		}
		off += 4
	}
	var out []netip.Addr
	minTTL := uint32(0)
	for range an {
		var err error
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return nil, 0, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		ttl := binary.BigEndian.Uint32(msg[off+4:])
		size := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+size > len(msg) {
			return nil, 0, errMalformed
		}
		data := msg[off : off+size]
		off += size
		var addr netip.Addr
		switch {
		case typ == TypeA && size == 4:
			addr = netip.AddrFrom4([4]byte(data))
		case typ == TypeAAAA && size == 16:
			addr = netip.AddrFrom16([16]byte(data))
		default:
			continue
		}
		out = append(out, addr)
		if minTTL == 0 || ttl < minTTL {
			minTTL = ttl
		}
	}
	return out, minTTL, nil
}

// skipName пропускает имя, в том числе сжатое указателем.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errMalformed
		}
		n := int(msg[off])
		switch {
		case n == 0:
			return off + 1, nil
		case n&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errMalformed
			}
			return off + 2, nil
		case n > 63:
			return 0, errMalformed
		}
		off += n + 1
	}
}
