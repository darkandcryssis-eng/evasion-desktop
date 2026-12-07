// Package dpisig распознаёт быстрые признаки вмешательства DPI: подменный
// HTTP-редирект на страницу-заглушку и сброс соединения, присланный не
// сервером. По ним провал засчитывается сразу, без ожидания таймаута.
package dpisig

import (
	"bytes"
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// maxHead — сколько байт ответа смотрим в поисках статуса и Location.
const maxHead = 8 << 10

// ForgedTTLDelta — расхождение TTL сброса и SYN-ACK того же адреса, начиная с
// которого сброс считается присланным с пути, а не сервером. Единица допускает
// смену маршрута между пакетами.
const ForgedTTLDelta = 2

// ReplyHead — статус и Location из начала HTTP/1.x ответа.
type ReplyHead struct {
	Status   int
	Location string
}

// ParseReplyHead разбирает строку статуса и заголовок Location из начала
// ответа. ok=false — это не HTTP/1.x ответ или заголовки ещё не дочитаны до
// статуса.
func ParseReplyHead(b []byte) (ReplyHead, bool) {
	if len(b) > maxHead {
		b = b[:maxHead]
	}
	line, rest, _ := bytes.Cut(b, []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("HTTP/1.")) {
		return ReplyHead{}, false
	}
	fields := bytes.Fields(line)
	if len(fields) < 2 || len(fields[1]) != 3 {
		return ReplyHead{}, false
	}
	status, err := strconv.Atoi(string(fields[1]))
	if err != nil || status < 100 || status > 599 {
		return ReplyHead{}, false
	}
	head := ReplyHead{Status: status}
	for len(rest) > 0 {
		var h []byte
		h, rest, _ = bytes.Cut(rest, []byte("\n"))
		h = bytes.TrimRight(h, "\r")
		if len(h) == 0 {
			break
		}
		name, value, found := bytes.Cut(h, []byte(":"))
		if found && strings.EqualFold(string(bytes.TrimSpace(name)), "location") {
			head.Location = string(bytes.TrimSpace(value))
			break
		}
	}
	return head, true
}

// isRedirect — коды, которыми заглушки уводят браузер.
func isRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// ForeignRedirect сообщает, что ответ уводит на другой регистрируемый домен,
// чем запрошенный host. Относительный Location, переход на поддомен или с
// www на голое имя — свой домен и признаком не считаются.
func ForeignRedirect(head ReplyHead, host string) bool {
	if !isRedirect(head.Status) || head.Location == "" {
		return false
	}
	u, err := url.Parse(head.Location)
	if err != nil || u.Host == "" {
		return false
	}
	to := u.Hostname()
	from := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		from = h
	}
	return registrable(to) != registrable(from)
}

// registrable возвращает eTLD+1 имени в нижнем регистре, а для IP-адреса и
// имени без публичного суффикса — само имя.
func registrable(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if net.ParseIP(name) != nil {
		return name
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return d
	}
	return name
}

// ForgedReset сообщает, что сброс пришёл не от сервера: его TTL расходится с
// TTL SYN-ACK того же адреса на ForgedTTLDelta и больше. Фильтр на пути
// подставляет свой TTL — ближе к клиенту или с другим начальным значением.
func ForgedReset(synAckTTL, rstTTL uint8) bool {
	d := int(synAckTTL) - int(rstTTL)
	if d < 0 {
		d = -d
	}
	return d >= ForgedTTLDelta
}
