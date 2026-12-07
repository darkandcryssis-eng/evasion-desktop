package generator

import (
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// Пространство параметров: из чего генератор собирает гены.
//
// Пространство намеренно смещено к значениям, которые на живом DPI уже себя
// показали (малые TTL, уведённый в прошлое seq, разрез по структурной точке), а
// не раскатано равномерно по диапазону поля: равномерный выбор из 2^32 значений
// seq почти никогда не даст «в прошлое», и поиск тратил бы поколения на заведомо
// бесполезные гены. Редкие «дикие» значения всё равно порождаются — иначе поиск
// не нашёл бы приёма, которого нет в этом списке.
const (
	// pPayloadPreset — доля фейков тела, собранных из пресета или клона, а не
	// из случайных байт. Фейк, похожий на настоящий ClientHello, проходит те
	// проверки DPI, на которых узор из случайных байт отсеивается.
	pPayloadPreset = 0.65
	// pClonePreset — доля клона живого ClientHello среди пресетных фейков.
	pClonePreset = 0.4
	// pTwinFake — доля фейков-двойников части (match_length).
	pTwinFake = 0.15
	// pAutoTTL — доля auto_ttl среди правок TTL: измеренное число переходов
	// бьёт угаданное, но работает не везде, поэтому не вытесняет константу.
	pAutoTTL = 0.35
	// pKnownDelta — доля известных дельт среди прибавлений к seq/ack.
	pKnownDelta = 0.75
	// pCutShift — доля разрезов со сдвигом от структурной точки.
	pCutShift = 0.35
	// pFragDelay — доля разрезов с паузой между частями.
	pFragDelay = 0.25
	// pOverlapOffset — доля tcp_overlap в форме split-seqovl (со смещением).
	pOverlapOffset = 0.4
	// pFragProtoAlt — доля разрезов не на уровне TCP, когда альтернатива есть.
	pFragProtoAlt = 0.3
)

// usefulSeqDeltas — знаковые дельты для seq/ack, уводящие сегмент за окно TCP.
// Именно это делает фейк фейком без порчи контрольной суммы: сервер отбрасывает
// сегмент по правилам TCP, а DPI его уже учёл.
var usefulSeqDeltas = []int64{-3000, -10000, -66000, 1000000, -1000000}

// usefulTTLs — малые TTL: фейк умирает по дороге к серверу, но DPI его видит.
var usefulTTLs = []uint64{1, 2, 3, 4, 5, 6, 8, 10, 12}

// usefulDelaysMs — паузы между частями. Миллисекунды, а не секунды: пауза
// должна разнести части по разным пакетам сборщика DPI, не замедляя соединение.
var usefulDelaysMs = []int{5, 10, 20, 50, 100, 200}

// decoySNINames — имена для подменного server_name в клоне. Крупные сайты,
// которые не блокируют: по имени фейк выглядит обычным соединением.
var decoySNINames = []string{
	"www.google.com", "www.microsoft.com", "yandex.ru", "vk.com",
	"www.apple.com", "cloudflare.com",
}

// usefulTCPFlags — наборы флагов для подмены. RST и FIN не берём: они рвут
// настоящее соединение, если правка окажется не на фейковой ветви.
var usefulTCPFlags = []uint64{
	0x02,        // SYN вместо ACK: часть DPI считает такой сегмент новым потоком
	0x08,        // PSH без ACK
	0x10 | 0x08, // PSH+ACK
	0x10 | 0x20, // ACK+URG
}

// randomTamperParams собирает валидные параметры правки: поле из разрешённых,
// режим и значение — по правилам поля.
func (g *Generator) randomTamperParams() *strategy.TamperParams {
	f := g.tamperFields[g.rng.IntN(len(g.tamperFields))]
	switch {
	case f.IsPayload():
		return g.randomPayloadTamper(f)
	case f == strategy.FieldIPv4TTL || f == strategy.FieldIPv6HopLimit:
		return g.randomTTLTamper(f)
	case f == strategy.FieldTCPSeq || f == strategy.FieldTCPAck:
		return g.randomSeqTamper(f)
	case f == strategy.FieldTCPFlags:
		return &strategy.TamperParams{
			Field: f, Mode: strategy.TamperReplace,
			Value: usefulTCPFlags[g.rng.IntN(len(usefulTCPFlags))],
		}
	default:
		return g.randomPlainTamper(f)
	}
}

// randomPayloadTamper выбирает тело фейка: двойник части, пресет, клон живого
// ClientHello или случайные байты заданной длины.
func (g *Generator) randomPayloadTamper(f strategy.FieldID) *strategy.TamperParams {
	p := &strategy.TamperParams{Field: f, Mode: strategy.TamperReplace}
	switch {
	case g.rng.Float64() < pTwinFake:
		p.MatchLength = true
		p.CloneSNI = g.randomDecoySNI()
	case g.rng.Float64() < pPayloadPreset:
		if g.rng.Float64() < pClonePreset {
			p.Preset = strategy.PresetTLSClone
			p.CloneSNI = g.randomDecoySNI()
		} else {
			p.Preset = g.randomFakePreset()
		}
	default:
		p.Length = 1 + g.rng.IntN(g.fakeLenCap())
	}
	return p
}

// randomTTLTamper правит время жизни: измеренным числом переходов (auto_ttl)
// либо малой константой.
func (g *Generator) randomTTLTamper(f strategy.FieldID) *strategy.TamperParams {
	if g.rng.Float64() < pAutoTTL {
		// Дельта к измеренному числу переходов; предел режима — 8.
		return &strategy.TamperParams{Field: f, Mode: strategy.TamperAutoTTL, Value: uint64(g.rng.IntN(6))}
	}
	return &strategy.TamperParams{
		Field: f, Mode: strategy.TamperReplace,
		Value: usefulTTLs[g.rng.IntN(len(usefulTTLs))],
	}
}

// randomSeqTamper уводит номер последовательности или подтверждения: обычно на
// одну из известных дельт, изредка на случайную.
func (g *Generator) randomSeqTamper(f strategy.FieldID) *strategy.TamperParams {
	if g.rng.Float64() < pKnownDelta {
		d := usefulSeqDeltas[g.rng.IntN(len(usefulSeqDeltas))]
		return &strategy.TamperParams{Field: f, Mode: strategy.TamperAdd, Value: signedDelta(d)}
	}
	return g.randomPlainTamper(f)
}

// randomPlainTamper — общий случай числового поля: замена, прибавление или
// порча.
func (g *Generator) randomPlainTamper(f strategy.FieldID) *strategy.TamperParams {
	switch g.rng.IntN(3) {
	case 0:
		p := &strategy.TamperParams{Field: f, Mode: strategy.TamperReplace}
		if max, ok := f.MaxValue(); ok {
			p.Value = g.boundedValue(max)
		}
		return p
	case 1:
		return &strategy.TamperParams{Field: f, Mode: strategy.TamperAdd, Value: uint64(1 + g.rng.IntN(8))}
	default:
		return &strategy.TamperParams{Field: f, Mode: strategy.TamperCorrupt}
	}
}

// signedDelta переводит знаковую дельту в дополнительный код 32-битного поля:
// прибавление считается по модулю ширины поля, поэтому отрицательная дельта —
// это большое беззнаковое число.
func signedDelta(d int64) uint64 { return uint64(uint32(int32(d))) }

// randomDecoySNI выбирает подменное имя для клона.
func (g *Generator) randomDecoySNI() string {
	return decoySNINames[g.rng.IntN(len(decoySNINames))]
}

// randomFakePreset выбирает пресет фейка, умещающийся в предел длины.
func (g *Generator) randomFakePreset() string {
	names := strategy.FakePresetNames()
	for i := 0; i < len(names); i++ {
		name := names[g.rng.IntN(len(names))]
		if b, ok := strategy.FakePreset(name); ok && len(b) <= g.limits.MaxFakePayload {
			return name
		}
	}
	return strategy.PresetTLSGoogle
}

// randomTCPOverlapParams выбирает cover-пресет для tcp_overlap из набора
// пресетов фиксированного размера (CoverPresetNames) и, по жребию, смещение
// формы split-seqovl. Перебираются только пресеты единого размера: механика
// overlap завязана на длину cover'а, и пресет переменного размера сломал бы
// расчёт смещения. Разные имена дают разный SNI прикрытия — это и есть полезная
// степень свободы для поиска.
func (g *Generator) randomTCPOverlapParams() *strategy.TCPOverlapParams {
	names := strategy.CoverPresetNames()
	p := &strategy.TCPOverlapParams{Preset: names[g.rng.IntN(len(names))]}
	if g.rng.Float64() < pOverlapOffset {
		// Малое смещение: разрез должен попасть в начало сообщения, где лежат
		// границы записи и имя, и оставить место под нахлёст (см. walkTCPOverlap).
		p.Offset = 1 + g.rng.IntN(64)
	}
	return p
}

// randomFragmentParams собирает валидные параметры разреза: ровно один способ
// задания места (вид точки со сдвигом или смещение), допустимые уровень,
// порядок и пауза.
func (g *Generator) randomFragmentParams() *strategy.FragmentParams {
	p := &strategy.FragmentParams{Proto: g.randomFragProto(), Order: g.randomFragOrder()}
	cuts := core.CutKinds()
	if len(cuts) > 0 && g.rng.Float64() < pCutByKind {
		p.At = cuts[g.rng.IntN(len(cuts))]
		if g.rng.Float64() < pCutShift {
			p.AtShift = g.randomCutShift()
		}
	} else {
		// Смещение от 1: ноль означал бы «не задано» и отвергался бы валидацией.
		p.Offset = 1 + g.rng.IntN(g.offsetCap())
	}
	if g.caps.Has(core.CapDelay) && g.rng.Float64() < pFragDelay {
		p.DelayMs = g.randomDelayMs()
	}
	return p
}

// randomCutShift возвращает ненулевой сдвиг от структурной точки в пределах
// MaxCutShift. Сдвиги малы: смысл сдвига — уточнить границу («на байт позже
// начала имени»), а не уехать в соседнюю структуру.
func (g *Generator) randomCutShift() int {
	const typical = 8
	limit := typical
	if g.limits.MaxCutShift < limit {
		limit = g.limits.MaxCutShift
	}
	if limit < 1 {
		return 0
	}
	shift := 1 + g.rng.IntN(limit)
	if g.rng.Float64() < 0.5 {
		shift = -shift
	}
	return shift
}

// randomDelayMs выбирает паузу между частями в пределах лимита.
func (g *Generator) randomDelayMs() int {
	for i := 0; i < len(usefulDelaysMs); i++ {
		d := usefulDelaysMs[g.rng.IntN(len(usefulDelaysMs))]
		if d <= g.limits.MaxFragmentDelayMs {
			return d
		}
	}
	return 0
}

// randomFragProto выбирает уровень фрагментации из доступных возможностями.
// Опора — TCP (его умеет любой пакетный исполнитель); IP и разрез TLS-записи
// берутся реже: первый требует контроля фрагментации, второй применим только к
// настоящему ClientHello.
func (g *Generator) randomFragProto() strategy.FragProto {
	alts := make([]strategy.FragProto, 0, 2)
	if g.caps.Has(core.CapFragmentIP) {
		alts = append(alts, strategy.FragIP)
	}
	alts = append(alts, strategy.FragTLSRecord)
	if !g.caps.Has(core.CapFragmentTCP) {
		if g.caps.Has(core.CapFragmentIP) {
			return strategy.FragIP
		}
		return strategy.FragTLSRecord
	}
	if g.rng.Float64() < pFragProtoAlt {
		return alts[g.rng.IntN(len(alts))]
	}
	return strategy.FragTCP
}

// randomFragOrder выбирает порядок отправки: обратный только если исполнитель
// умеет переупорядочивать (4.7).
func (g *Generator) randomFragOrder() strategy.FragOrder {
	if g.caps.Has(core.CapReorder) && g.rng.Float64() < 0.5 {
		return strategy.FragReverse
	}
	return strategy.FragForward
}

// fakeLenCap — верхняя граница длины фейка тела: не больше предела и не
// абсурдно большая (типичный ClientHello — сотни байт).
func (g *Generator) fakeLenCap() int {
	const typical = 512
	if g.limits.MaxFakePayload < typical {
		return g.limits.MaxFakePayload
	}
	return typical
}

// offsetCap — верхняя граница числового смещения разреза: небольшая, чтобы
// разрез попадал в начало сообщения, где и лежат значимые границы.
func (g *Generator) offsetCap() int {
	const typical = 256
	if g.limits.MaxFragmentOffset < typical {
		return g.limits.MaxFragmentOffset
	}
	return typical
}

// boundedValue возвращает случайное значение в [0, max], не раздувая его до
// полной ширины широких полей (для seq/ack полная ширина не нужна поиску).
func (g *Generator) boundedValue(max uint64) uint64 {
	const cap64 = 1 << 16
	if max > cap64 {
		max = cap64
	}
	return g.rng.Uint64N(max + 1)
}
