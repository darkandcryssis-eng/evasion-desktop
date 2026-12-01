package albion

import (
	"encoding/binary"
	"errors"
)

// Команды транспорта Photon (ENet), нужные для проверки связи.
const (
	cmdAck           = 1
	cmdConnect       = 2
	cmdVerifyConnect = 3
	cmdDisconnect    = 4
	cmdPing          = 5

	photonHeaderLen  = 12
	photonCommandLen = 12
	controlChannel   = 0xff
	unassignedPeer   = 0xffff
)

type command struct {
	kind    byte
	seq     uint32
	payload []byte
}

type datagram struct {
	peer      uint16
	sentTime  uint32
	challenge uint32
	commands  []command
}

func appendHeader(b []byte, peer uint16, count byte, sentTime, challenge uint32) []byte {
	b = binary.BigEndian.AppendUint16(b, peer)
	b = append(b, 0, count)
	b = binary.BigEndian.AppendUint32(b, sentTime)
	return binary.BigEndian.AppendUint32(b, challenge)
}

func appendCommand(b []byte, kind, flags byte, seq uint32, payload []byte) []byte {
	b = append(b, kind, controlChannel, flags, 4)
	b = binary.BigEndian.AppendUint32(b, uint32(photonCommandLen+len(payload)))
	b = binary.BigEndian.AppendUint32(b, seq)
	return append(b, payload...)
}

// connectPacket — первый пакет клиента: тот же, что шлёт игра при входе.
func connectPacket(sentTime, challenge uint32) []byte {
	p := make([]byte, 32)
	binary.BigEndian.PutUint16(p[2:], 1200) // MTU
	p[6] = 0x80                             // окно 32768
	p[11] = 2                               // каналы
	p[22], p[23] = 0x13, 0x88               // таймаут 5000 мс
	p[27], p[31] = 2, 2
	b := appendHeader(make([]byte, 0, 56), unassignedPeer, 1, sentTime, challenge)
	return appendCommand(b, cmdConnect, 1, 1, p)
}

func ackPacket(peer uint16, sentTime, challenge, ackedSeq, ackedTime uint32) []byte {
	p := binary.BigEndian.AppendUint32(nil, ackedSeq)
	p = binary.BigEndian.AppendUint32(p, ackedTime)
	b := appendHeader(make([]byte, 0, 32), peer, 1, sentTime, challenge)
	return appendCommand(b, cmdAck, 0, 0, p)
}

func pingPacket(peer uint16, sentTime, challenge, seq uint32) []byte {
	b := appendHeader(make([]byte, 0, 24), peer, 1, sentTime, challenge)
	return appendCommand(b, cmdPing, 1, seq, nil)
}

func disconnectPacket(peer uint16, sentTime, challenge uint32) []byte {
	b := appendHeader(make([]byte, 0, 24), peer, 1, sentTime, challenge)
	return appendCommand(b, cmdDisconnect, 2, 0, nil)
}

var errMalformed = errors.New("не похоже на ответ Photon")

func parseDatagram(b []byte) (datagram, error) {
	if len(b) < photonHeaderLen {
		return datagram{}, errMalformed
	}
	d := datagram{
		peer:      binary.BigEndian.Uint16(b),
		sentTime:  binary.BigEndian.Uint32(b[4:]),
		challenge: binary.BigEndian.Uint32(b[8:]),
	}
	count := int(b[3])
	b = b[photonHeaderLen:]
	for range count {
		if len(b) < photonCommandLen {
			return datagram{}, errMalformed
		}
		size := int(binary.BigEndian.Uint32(b[4:]))
		if size < photonCommandLen || size > len(b) {
			return datagram{}, errMalformed
		}
		d.commands = append(d.commands, command{kind: b[0], seq: binary.BigEndian.Uint32(b[8:]), payload: b[photonCommandLen:size]})
		b = b[size:]
	}
	return d, nil
}

// acks сообщает, подтверждает ли ответ команду с номером seq.
func (d datagram) acks(seq uint32) bool {
	for _, c := range d.commands {
		if c.kind == cmdAck && len(c.payload) >= 4 && binary.BigEndian.Uint32(c.payload) == seq {
			return true
		}
	}
	return false
}
