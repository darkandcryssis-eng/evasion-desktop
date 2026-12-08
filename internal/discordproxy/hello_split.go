package discordproxy

import (
	"bufio"
	"bytes"
	"io"
)

const (
	tlsHandshake    = 0x16
	tlsRecordHeader = 5
	tlsRecordMax    = 16384
)

// splitHello читает первую запись TLS клиента и возвращает её двумя записями
// с границей внутри имени узла: фильтр, читающий ClientHello из одной записи,
// имени не находит, а сервер склеивает сообщение по правилам TLS. Прокси сам
// пишет поток узлу, поэтому лишние 5 байт заголовка ничего не ломают. Если в
// начале потока не ClientHello, возвращает nil и ничего не читает сверх
// заголовка в буфере reader.
func splitHello(r *bufio.Reader, host string) ([]byte, error) {
	head, err := r.Peek(tlsRecordHeader)
	if err != nil {
		return nil, err
	}
	size := int(head[3])<<8 | int(head[4])
	if head[0] != tlsHandshake || head[1] != 3 || size < 2 || size > tlsRecordMax {
		return nil, nil
	}
	record := make([]byte, tlsRecordHeader+size)
	if _, err := io.ReadFull(r, record); err != nil {
		return nil, err
	}
	body := record[tlsRecordHeader:]
	if body[0] != 1 { // не ClientHello: отдаём как пришло
		return record, nil
	}
	cut := len(body) / 2
	if at := bytes.Index(body, []byte(host)); host != "" && at >= 0 {
		cut = at + len(host)/2
	}
	if cut < 1 || cut >= len(body) {
		return record, nil
	}
	out := make([]byte, 0, len(record)+tlsRecordHeader)
	for _, part := range [][]byte{body[:cut], body[cut:]} {
		out = append(out, record[0], record[1], record[2], byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
	}
	return out, nil
}
