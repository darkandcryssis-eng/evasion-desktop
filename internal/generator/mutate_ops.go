package generator

import (
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// MutationOp — вид мутации. Виды названы и считаются отдельно, потому что
// поиск выбирает их не поровну: оператор, чьи потомки чаще оказываются лучше
// родителя, должен применяться чаще (см. selectOp).
type MutationOp uint8

const (
	// OpParamTweak — мелкий сдвиг одного параметра: TTL на единицу, соседняя
	// точка разреза, другая задержка. Шаг поиска, уточняющий найденное.
	OpParamTweak MutationOp = iota
	// OpParamRemake — параметры узла собираются заново. Прыжок внутри одного
	// гена: форма дерева сохраняется, значения меняются целиком.
	OpParamRemake
	// OpSubtree — узел заменяется новым случайным поддеревом.
	OpSubtree
	// OpWrapFake — поддерево оборачивается в дубликат с фейком: рядом с
	// настоящей отправкой идёт подложная.
	OpWrapFake
	// OpAddSplit — поддерево оборачивается в разрез: обе части получают то же
	// обращение, что и исходный узел (multisplit).
	OpAddSplit
	// OpUnwrap — обёртка снимается, остаётся одна из ветвей. Обратен двум
	// предыдущим: без него дерево только росло бы.
	OpUnwrap
	// OpSwapBranches — ветви узла меняются местами: другая часть получает
	// фейк, другая часть уходит первой.
	OpSwapBranches
	// OpRepeat — поддерево повторяется дважды (repeats).
	OpRepeat
	numMutationOps
)

// String даёт имя вида для отчётов и тестов.
func (o MutationOp) String() string {
	switch o {
	case OpParamTweak:
		return "param_tweak"
	case OpParamRemake:
		return "param_remake"
	case OpSubtree:
		return "subtree"
	case OpWrapFake:
		return "wrap_fake"
	case OpAddSplit:
		return "add_split"
	case OpUnwrap:
		return "unwrap"
	case OpSwapBranches:
		return "swap_branches"
	case OpRepeat:
		return "repeat"
	default:
		return "unknown"
	}
}

// mutationOps — порядок перебора видов; от него зависит воспроизводимость.
var mutationOps = [numMutationOps]MutationOp{
	OpParamTweak, OpParamRemake, OpSubtree, OpWrapFake,
	OpAddSplit, OpUnwrap, OpSwapBranches, OpRepeat,
}

// opStat — счётчики одного вида мутации.
type opStat struct {
	tries int
	wins  int
}

// MutationStat — наблюдаемая статистика вида мутации.
type MutationStat struct {
	Op     MutationOp
	Tries  int
	Wins   int
	Weight float64
}

// MutationStats возвращает накопленную статистику по видам мутаций в
// фиксированном порядке. Нужна отчётам и тестам: по ней видно, какой приём
// действительно двигает поиск на этой сети.
func (g *Generator) MutationStats() []MutationStat {
	out := make([]MutationStat, 0, numMutationOps)
	for _, op := range mutationOps {
		st := g.opStats[op]
		out = append(out, MutationStat{Op: op, Tries: st.tries, Wins: st.wins, Weight: g.opWeight(op)})
	}
	return out
}

// RewardMutation учитывает исход мутации: improved означает, что потомок
// оказался приспособленнее родителя. Вызывает тот, кто мерит приспособленность
// (поиск): генератор сам исходов не знает.
func (g *Generator) RewardMutation(op MutationOp, improved bool) {
	if op >= numMutationOps {
		return
	}
	st := &g.opStats[op]
	st.tries++
	if improved {
		st.wins++
	}
	// Периодическое затухание: половинится всё сразу, поэтому соотношения
	// сохраняются, а старые наблюдения теряют вес. Иначе оператор, удачный в
	// начале перебора, навсегда вытеснил бы остальные, даже когда DPI сменил
	// правила посреди поиска.
	if st.tries >= opDecayAfter {
		for i := range g.opStats {
			g.opStats[i].tries /= 2
			g.opStats[i].wins /= 2
		}
	}
}

const (
	// opDecayAfter — после скольких наблюдений одного вида статистика
	// половинится.
	opDecayAfter = 64
	// opExplore — виртуальные наблюдения в оценке доли успеха (правило
	// Лапласа). Держат вес неиспробованного вида около половины, так что ни
	// один приём не исчезает из перебора совсем.
	opExplore = 2.0
)

// opWeight — оценка доли успеха вида по правилу Лапласа.
func (g *Generator) opWeight(op MutationOp) float64 {
	st := g.opStats[op]
	return (float64(st.wins) + 1) / (float64(st.tries) + opExplore)
}

// selectOp выбирает вид мутации с вероятностью, пропорциональной его оценке
// успеха.
func (g *Generator) selectOp() MutationOp {
	var total float64
	var w [numMutationOps]float64
	for _, op := range mutationOps {
		w[op] = g.opWeight(op)
		total += w[op]
	}
	r := g.rng.Float64() * total
	for _, op := range mutationOps {
		r -= w[op]
		if r <= 0 {
			return op
		}
	}
	return OpParamRemake
}

// applyOp применяет вид мутации к узлу. Возвращает false, если вид к этому
// узлу неприменим (например, снятие обёртки с листа) — тогда вызывающий
// пробует другой узел или другой вид.
func (g *Generator) applyOp(op MutationOp, nr nodeRef) bool {
	switch op {
	case OpParamTweak:
		return g.tweakParams(nr.node)
	case OpParamRemake:
		if !hasParams(nr.node) {
			return false
		}
		g.remakeParams(nr.node)
		return true
	case OpSubtree:
		budget := g.maxDepth - nr.depth + 1
		if budget < 1 {
			budget = 1
		}
		*nr.node = *g.randomAction(budget)
		return true
	case OpWrapFake:
		if !g.caps.Has(core.CapDuplicate) || !g.caps.Has(core.CapTamper) {
			return false
		}
		orig := cloneAction(nr.node)
		*nr.node = strategy.Action{
			Kind:  core.ActionDuplicate,
			Left:  g.fakeWrapper(cloneAction(orig)),
			Right: orig,
		}
		return true
	case OpAddSplit:
		if !g.caps.Has(core.CapFragmentTCP) && !g.caps.Has(core.CapFragmentIP) {
			return false
		}
		orig := cloneAction(nr.node)
		*nr.node = strategy.Action{
			Kind:   core.ActionFragment,
			Params: g.randomFragmentParams(),
			Left:   orig,
			Right:  cloneAction(orig),
		}
		return true
	case OpUnwrap:
		kept := nr.node.Left
		if kept == nil {
			return false
		}
		if nr.node.Right != nil && g.rng.Float64() < 0.5 {
			kept = nr.node.Right
		}
		*nr.node = *cloneAction(kept)
		return true
	case OpSwapBranches:
		if nr.node.Right == nil {
			return false
		}
		nr.node.Left, nr.node.Right = nr.node.Right, nr.node.Left
		return true
	case OpRepeat:
		if !g.caps.Has(core.CapDuplicate) {
			return false
		}
		orig := cloneAction(nr.node)
		*nr.node = strategy.Action{
			Kind:  core.ActionDuplicate,
			Left:  cloneAction(orig),
			Right: orig,
		}
		return true
	default:
		return false
	}
}

// fakeWrapper надевает на поддерево обман: правку заголовка, от которой сервер
// отбросит сегмент (малый TTL или уведённый за окно seq), и подмену тела.
// Именно такая пара и делает «фейк» — одной подмены тела мало: сегмент дошёл
// бы до сервера и сломал рукопожатие.
func (g *Generator) fakeWrapper(child *strategy.Action) *strategy.Action {
	payload := g.randomPayloadTamper(strategy.FieldPayload)
	inner := &strategy.Action{Kind: core.ActionTamper, Params: payload, Left: child}

	var header *strategy.TamperParams
	switch {
	case g.ipVersion == 6:
		header = g.randomTTLTamper(strategy.FieldIPv6HopLimit)
	case g.rng.Float64() < 0.5:
		header = g.randomTTLTamper(strategy.FieldIPv4TTL)
	default:
		header = g.randomSeqTamper(strategy.FieldTCPSeq)
	}
	return &strategy.Action{Kind: core.ActionTamper, Params: header, Left: inner}
}
