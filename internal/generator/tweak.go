package generator

import (
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// tweakParams меняет один параметр узла на соседнее значение, не трогая ни вид
// узла, ни его ветви.
//
// Это самый мелкий шаг поиска, и ради него операторы разделены: пересборка
// параметров уводит ген куда угодно, а нужно уметь уточнять найденное — «тот же
// приём, но TTL на единицу больше» или «разрез на два байта позже». Без такого
// шага перебор не сходится, а прыгает. Возвращает false, если менять нечего.
func (g *Generator) tweakParams(a *strategy.Action) bool {
	switch p := a.Params.(type) {
	case *strategy.TamperParams:
		return g.tweakTamper(p)
	case *strategy.FragmentParams:
		return g.tweakFragment(p)
	case *strategy.TCPOverlapParams:
		return g.tweakOverlap(p)
	default:
		return false
	}
}

// tweakTamper двигает правку: соседний TTL, соседняя дельта, другой пресет или
// другое подменное имя.
func (g *Generator) tweakTamper(p *strategy.TamperParams) bool {
	switch {
	case p.Field.IsPayload():
		return g.tweakPayload(p)
	case p.Field == strategy.FieldIPv4TTL || p.Field == strategy.FieldIPv6HopLimit:
		return g.tweakTTL(p)
	case p.Field == strategy.FieldTCPSeq || p.Field == strategy.FieldTCPAck:
		return g.tweakSeq(p)
	default:
		return g.tweakNumeric(p)
	}
}

// tweakPayload меняет тело фейка на соседнее: другое подменное имя, другой
// пресет, длина на шаг больше или меньше.
func (g *Generator) tweakPayload(p *strategy.TamperParams) bool {
	switch {
	case p.CloneSNI != "":
		// Другое подменное имя: самый безобидный шаг — приём тот же, меняется
		// только то, за какой сайт выдаёт себя фейк.
		name := g.randomDecoySNI()
		if name == p.CloneSNI {
			return false
		}
		p.CloneSNI = name
		return true
	case p.MatchLength:
		p.CloneSNI = g.randomDecoySNI()
		return true
	case p.Preset != "":
		if g.rng.Float64() < 0.3 {
			// Переход к клону живого ClientHello: та же роль, но отпечаток
			// совпадёт с браузером.
			p.Preset = strategy.PresetTLSClone
			p.CloneSNI = g.randomDecoySNI()
			return true
		}
		name := g.randomFakePreset()
		if name == p.Preset {
			return false
		}
		p.Preset = name
		return true
	default:
		step := 32 + g.rng.IntN(224)
		if g.rng.Float64() < 0.5 {
			step = -step
		}
		return setFakeLength(p, p.Length+step, g.limits.MaxFakePayload)
	}
}

// setFakeLength кладёт длину фейка в допустимые границы; false, если значение
// не изменилось.
func setFakeLength(p *strategy.TamperParams, n, max int) bool {
	if n < 1 {
		n = 1
	}
	if n > max {
		n = max
	}
	if n == p.Length {
		return false
	}
	p.Length = n
	return true
}

// tweakTTL двигает время жизни на шаг или переключает способ его задания.
func (g *Generator) tweakTTL(p *strategy.TamperParams) bool {
	if p.Mode == strategy.TamperAutoTTL {
		if g.rng.Float64() < 0.25 {
			// Назад к константе: измеренное число переходов работает не на
			// всяком маршруте.
			p.Mode = strategy.TamperReplace
			p.Value = usefulTTLs[g.rng.IntN(len(usefulTTLs))]
			return true
		}
		return stepValue(&p.Value, g.ttlStep(), 0, 8)
	}
	if p.Mode == strategy.TamperReplace {
		if g.rng.Float64() < 0.2 {
			p.Mode = strategy.TamperAutoTTL
			p.Value = uint64(g.rng.IntN(6))
			return true
		}
		return stepValue(&p.Value, g.ttlStep(), 1, 32)
	}
	return g.tweakNumeric(p)
}

// ttlStep — шаг изменения TTL: ±1…±3.
func (g *Generator) ttlStep() int64 {
	step := int64(1 + g.rng.IntN(3))
	if g.rng.Float64() < 0.5 {
		step = -step
	}
	return step
}

// stepValue прибавляет шаг к значению, удерживая его в [min, max]; false,
// если значение не изменилось.
func stepValue(v *uint64, step int64, min, max uint64) bool {
	n := int64(*v) + step
	if n < int64(min) {
		n = int64(min)
	}
	if n > int64(max) {
		n = int64(max)
	}
	if uint64(n) == *v {
		return false
	}
	*v = uint64(n)
	return true
}

// tweakSeq двигает уведённый номер последовательности: масштабирует текущую
// дельту или берёт соседнюю из известных.
func (g *Generator) tweakSeq(p *strategy.TamperParams) bool {
	if p.Mode != strategy.TamperAdd {
		return g.tweakNumeric(p)
	}
	cur := int64(int32(uint32(p.Value)))
	var next int64
	switch g.rng.IntN(3) {
	case 0:
		next = cur * 2
	case 1:
		next = cur / 2
	default:
		next = usefulSeqDeltas[g.rng.IntN(len(usefulSeqDeltas))]
	}
	// Ноль бессмыслен: правка перестала бы что-либо делать, а узел остался бы.
	if next == 0 {
		next = usefulSeqDeltas[g.rng.IntN(len(usefulSeqDeltas))]
	}
	if signedDelta(next) == p.Value {
		return false
	}
	p.Value = signedDelta(next)
	return true
}

// tweakNumeric двигает обычное числовое поле на единицы или меняет режим
// правки, сохраняя поле.
func (g *Generator) tweakNumeric(p *strategy.TamperParams) bool {
	max := uint64(1)
	if m, ok := p.Field.MaxValue(); ok {
		max = m
	}
	switch p.Mode {
	case strategy.TamperReplace:
		if g.rng.Float64() < 0.15 {
			p.Mode = strategy.TamperCorrupt
			p.Value = 0
			return true
		}
		return stepValue(&p.Value, int64(1+g.rng.IntN(3))*plusMinus(g), 0, max)
	case strategy.TamperAdd:
		return stepValue(&p.Value, int64(1+g.rng.IntN(3))*plusMinus(g), 0, max)
	case strategy.TamperCorrupt:
		p.Mode = strategy.TamperReplace
		p.Value = g.boundedValue(max)
		return true
	default:
		return false
	}
}

// plusMinus возвращает ±1.
func plusMinus(g *Generator) int64 {
	if g.rng.Float64() < 0.5 {
		return -1
	}
	return 1
}

// tweakFragment двигает разрез: соседняя точка, сдвиг на байты, другой
// уровень, другой порядок, другая пауза.
func (g *Generator) tweakFragment(p *strategy.FragmentParams) bool {
	switch g.rng.IntN(5) {
	case 0:
		return g.neighbourCut(p)
	case 1:
		if p.At == core.CutNone {
			// Числовое смещение двигаем шагом, а не пересоздаём.
			n := p.Offset + (1+g.rng.IntN(16))*int(plusMinus(g))
			if n < 1 {
				n = 1
			}
			if n > g.limits.MaxFragmentOffset {
				n = g.limits.MaxFragmentOffset
			}
			if n == p.Offset {
				return false
			}
			p.Offset = n
			return true
		}
		shift := p.AtShift + (1+g.rng.IntN(3))*int(plusMinus(g))
		if shift > g.limits.MaxCutShift {
			shift = g.limits.MaxCutShift
		}
		if shift < -g.limits.MaxCutShift {
			shift = -g.limits.MaxCutShift
		}
		if shift == p.AtShift {
			return false
		}
		p.AtShift = shift
		return true
	case 2:
		proto := g.randomFragProto()
		if proto == p.Proto {
			return false
		}
		p.Proto = proto
		return true
	case 3:
		if !g.caps.Has(core.CapReorder) {
			return false
		}
		if p.Order == strategy.FragForward {
			p.Order = strategy.FragReverse
		} else {
			p.Order = strategy.FragForward
		}
		return true
	default:
		if !g.caps.Has(core.CapDelay) {
			return false
		}
		if p.DelayMs > 0 && g.rng.Float64() < 0.3 {
			p.DelayMs = 0
			return true
		}
		d := g.randomDelayMs()
		if d == p.DelayMs {
			return false
		}
		p.DelayMs = d
		return true
	}
}

// neighbourCut переставляет структурную точку на соседнюю в порядке их
// появления в сообщении: соседняя граница почти всегда и есть то, что нужно
// уточнить, а случайная точка — это уже другой приём.
func (g *Generator) neighbourCut(p *strategy.FragmentParams) bool {
	if p.At == core.CutNone {
		return false
	}
	kinds := core.CutKinds()
	idx := -1
	for i, k := range kinds {
		if k == p.At {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false
	}
	next := idx + 1
	if g.rng.Float64() < 0.5 {
		next = idx - 1
	}
	if next < 0 || next >= len(kinds) {
		next = idx - (next - idx)
	}
	if next < 0 || next >= len(kinds) || next == idx {
		return false
	}
	p.At = kinds[next]
	return true
}

// tweakOverlap двигает перекрытие: другой cover или смещение на несколько байт.
func (g *Generator) tweakOverlap(p *strategy.TCPOverlapParams) bool {
	if g.rng.Float64() < 0.5 {
		names := strategy.CoverPresetNames()
		name := names[g.rng.IntN(len(names))]
		if name == p.Preset {
			return false
		}
		p.Preset = name
		return true
	}
	n := p.Offset + (1+g.rng.IntN(8))*int(plusMinus(g))
	if n < 0 {
		n = 0
	}
	if n > g.limits.MaxFragmentOffset {
		n = g.limits.MaxFragmentOffset
	}
	if n == p.Offset {
		return false
	}
	p.Offset = n
	return true
}
