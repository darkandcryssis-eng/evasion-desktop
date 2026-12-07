package tlsfake

import (
	"encoding/binary"

	"github.com/fitting-1c/evasion/internal/tlsparse"
)

// DefaultCloneSNI — имя, которое клон ClientHello несёт, если стратегия не
// задала своё.
const DefaultCloneSNI = "www.google.com"

// MaxCloneSize — предел длины клона: фейк уходит одним сегментом и обязан
// уместиться в MTU пути с запасом на заголовки и опции.
const MaxCloneSize = 1400

const (
	extServerName   = 0x0000
	extPadding      = 0x0015
	extPreSharedKey = 0x0029
	extEarlyData    = 0x002a
	// maxSmallKeyShare — наибольший ключ классической кривой (secp521r1 — 133
	// байта). Гибридные постквантовые ключи (более 1 КБ) длиннее.
	maxSmallKeyShare = 133
)

type cloneExt struct {
	typ  uint16
	data []byte
}

// CloneClientHello собирает фейк из настоящего ClientHello: тот же набор и
// порядок расширений, шифры, GREASE и группы, но с другим именем в
// server_name. Так DPI, сверяющий отпечаток (JA3/JA4), видит тот же браузер,
// что и в настоящем соединении, а не встроенный шаблон.
//
// Сверх замены имени:
//   - pre_shared_key и early_data удаляются: в них билет настоящего сайта,
//     которого у фейка быть не должно;
//   - если запись длиннее MaxCloneSize, из key_share убираются длинные
//     постквантовые ключи;
//   - длина выравнивается расширением padding под исходную (или под
//     MaxCloneSize), чтобы фейк не выделялся размером;
//   - random, session_id, key_share и ECH заполняются свежими байтами из fill,
//     чтобы клон нельзя было сопоставить с настоящим ClientHello побайтно.
//
// Разбирается только первая TLS-запись, рукопожатие обязано целиком лежать в
// ней. false — вход не такой ClientHello или имя недопустимо; тогда
// вызывающий берёт обычный пресет.
func CloneClientHello(hello []byte, sni string, fill func([]byte)) ([]byte, bool) {
	if !ValidHostName(sni) {
		return nil, false
	}
	if len(hello) < 9 || hello[0] != 0x16 || hello[1] != 0x03 || hello[5] != 0x01 {
		return nil, false
	}
	recEnd := 5 + int(binary.BigEndian.Uint16(hello[3:5]))
	if recEnd > len(hello) {
		return nil, false
	}
	if 9+(int(hello[6])<<16|int(hello[7])<<8|int(hello[8])) != recEnd {
		return nil, false
	}
	// Ниже разбор только находит границы; допустимость записи и рукопожатия
	// проверяет тот же разборщик, что видит ClientHello в перехвате.
	if _, err := tlsparse.ParseClientHello(hello[:recEnd]); err != nil {
		return nil, false
	}
	p := 9 + 2 + 32
	if p+1 > recEnd {
		return nil, false
	}
	p += 1 + int(hello[p])
	if p+2 > recEnd {
		return nil, false
	}
	p += 2 + int(binary.BigEndian.Uint16(hello[p:]))
	if p+1 > recEnd {
		return nil, false
	}
	p += 1 + int(hello[p])
	if p+2 > recEnd {
		return nil, false
	}
	extStart := p + 2
	if extStart+int(binary.BigEndian.Uint16(hello[p:])) != recEnd {
		return nil, false
	}
	prefix := hello[9:p]

	var exts []cloneExt
	hasSNI := false
	for q := extStart; q < recEnd; {
		if q+4 > recEnd {
			return nil, false
		}
		typ := binary.BigEndian.Uint16(hello[q:])
		n := int(binary.BigEndian.Uint16(hello[q+2:]))
		if q+4+n > recEnd {
			return nil, false
		}
		data := hello[q+4 : q+4+n]
		q += 4 + n
		switch typ {
		case extPreSharedKey, extEarlyData:
			continue
		case extServerName:
			if hasSNI {
				return nil, false
			}
			hasSNI = true
			data = serverNameData(sni)
		}
		exts = append(exts, cloneExt{typ: typ, data: append([]byte(nil), data...)})
	}
	if !hasSNI {
		return nil, false
	}

	limit := MaxCloneSize - 9 - len(prefix) - 2
	if extsLen(exts) > limit {
		for i := range exts {
			switch exts[i].typ {
			case extKeyShare:
				if d, ok := smallKeyShares(exts[i].data); ok {
					exts[i].data = d
				}
			case extPadding:
				exts[i].data = exts[i].data[:0]
			}
		}
		if extsLen(exts) > limit {
			return nil, false
		}
	}
	padTo(&exts, min(recEnd-extStart, limit))

	body := make([]byte, 0, len(prefix)+2+extsLen(exts))
	body = append(body, prefix...)
	body = binary.BigEndian.AppendUint16(body, uint16(extsLen(exts)))
	for _, e := range exts {
		body = binary.BigEndian.AppendUint16(body, e.typ)
		body = binary.BigEndian.AppendUint16(body, uint16(len(e.data)))
		body = append(body, e.data...)
	}
	out := make([]byte, 0, 9+len(body))
	out = append(out, 0x16, hello[1], hello[2])
	out = binary.BigEndian.AppendUint16(out, uint16(4+len(body)))
	out = append(out, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	out = append(out, body...)
	if fill != nil && !Refresh(out, fill) {
		return nil, false
	}
	return out, true
}

func extsLen(exts []cloneExt) int {
	n := 0
	for _, e := range exts {
		n += 4 + len(e.data)
	}
	return n
}

// padTo доводит блок расширений до want байт: правит существующий padding или,
// если его нет, дописывает новый (на него нужно не меньше 4 байт). Нехватку
// места не исправить — длина остаётся как есть.
func padTo(exts *[]cloneExt, want int) {
	diff := want - extsLen(*exts)
	for i := range *exts {
		e := &(*exts)[i]
		if e.typ == extPadding {
			if n := len(e.data) + diff; n >= 0 {
				e.data = make([]byte, n)
			}
			return
		}
	}
	if diff >= 4 {
		*exts = append(*exts, cloneExt{typ: extPadding, data: make([]byte, diff-4)})
	}
}

// smallKeyShares оставляет в key_share только ключи классических кривых.
// false — список повреждён или после чистки пуст.
func smallKeyShares(data []byte) ([]byte, bool) {
	if len(data) < 2 || 2+int(binary.BigEndian.Uint16(data)) != len(data) {
		return nil, false
	}
	var list []byte
	for p := 2; p < len(data); {
		if p+4 > len(data) {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(data[p+2:]))
		if p+4+n > len(data) {
			return nil, false
		}
		if n <= maxSmallKeyShare {
			list = append(list, data[p:p+4+n]...)
		}
		p += 4 + n
	}
	if len(list) == 0 {
		return nil, false
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...), true
}

func serverNameData(sni string) []byte {
	entry := append([]byte{0x00}, u16(len(sni))...)
	entry = append(entry, sni...)
	return append(u16(len(entry)), entry...)
}

// ValidHostName сообщает, что name — DNS-имя из строчных латинских букв, цифр,
// дефисов и точек: такое безопасно вписывать в server_name.
func ValidHostName(name string) bool {
	if len(name) == 0 || len(name) > 253 || name[0] == '.' || name[len(name)-1] == '.' {
		return false
	}
	label := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if label == 0 || name[i-1] == '-' {
				return false
			}
			label = 0
			continue
		case c == '-':
			if label == 0 {
				return false
			}
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		default:
			return false
		}
		label++
		if label > 63 {
			return false
		}
	}
	return name[len(name)-1] != '-'
}
