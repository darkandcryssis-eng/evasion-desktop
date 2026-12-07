package generator

import (
	"math/rand/v2"
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// portfolioStrategy — приём из стартового портфеля: фейк с уведённым seq плюс
// разрез по имени. Мутации обязаны уточнять такую стратегию, а не стирать её.
const portfolioStrategy = `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"duplicate","left":{"kind":"tamper","params":{"field":"tcp_seq","mode":"add","value":4294957296},"left":{"kind":"tamper","params":{"field":"payload","mode":"replace","preset":"tls_clienthello_google"},"left":{"kind":"send"}}},"right":{"kind":"fragment","params":{"proto":"tcp","at":"inside_sni","order":"forward"},"left":{"kind":"send"},"right":{"kind":"send"}}}}]}`

func mustStrategy(t *testing.T, doc string) *strategy.Strategy {
	t.Helper()
	s, err := strategy.Unmarshal([]byte(doc), strategy.DefaultLimits())
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if s.ID == "" {
		id, err := strategy.ComputeID(s)
		if err != nil {
			t.Fatal(err)
		}
		s.ID = id
	}
	return s
}

func TestMutateUsesEveryOperator(t *testing.T) {
	caps := packetCaps()
	g := newGen(t, caps, 11)
	parent := mustStrategy(t, portfolioStrategy)
	used := map[MutationOp]int{}
	for i := 0; i < 4000; i++ {
		child, op, err := g.MutateOp(parent)
		if err != nil {
			t.Fatal(err)
		}
		assertSound(t, child, caps)
		used[op]++
	}
	for _, op := range mutationOps {
		if used[op] == 0 {
			t.Errorf("вид мутации %s ни разу не применён", op)
		}
	}
}

func TestMutateNeverReturnsSameStrategy(t *testing.T) {
	g := newGen(t, packetCaps(), 5)
	parent := mustStrategy(t, portfolioStrategy)
	for i := 0; i < 1000; i++ {
		child, _, err := g.MutateOp(parent)
		if err != nil {
			t.Fatal(err)
		}
		if child.ID == parent.ID {
			t.Fatal("мутация вернула ту же стратегию")
		}
	}
}

// Мелкий шаг обязан существовать: среди потомков должны встречаться такие, где
// изменился ровно один параметр, а форма дерева и остальные гены сохранились.
func TestTweakKeepsShapeAndChangesOneParam(t *testing.T) {
	g := newGen(t, packetCaps(), 23)
	parent := mustStrategy(t, portfolioStrategy)
	var neighbours int
	for i := 0; i < 2000; i++ {
		child, op, err := g.MutateOp(parent)
		if err != nil {
			t.Fatal(err)
		}
		if op != OpParamTweak {
			continue
		}
		if diff := paramDiff(t, parent, child); diff == 1 {
			neighbours++
		}
	}
	if neighbours == 0 {
		t.Fatal("ни одной мутации, меняющей ровно один параметр")
	}
}

// paramDiff считает, у скольких узлов различаются параметры; форма деревьев
// обязана совпадать, иначе тест падает.
func paramDiff(t *testing.T, a, b *strategy.Strategy) int {
	t.Helper()
	an, bn := collectNodes(a.Rules[0].Action), collectNodes(b.Rules[0].Action)
	if len(an) != len(bn) {
		t.Fatalf("tweak изменил форму дерева: узлов %d против %d", len(an), len(bn))
	}
	diff := 0
	for i := range an {
		if an[i].node.Kind != bn[i].node.Kind {
			t.Fatal("tweak изменил вид узла")
		}
		x, _ := strategy.Marshal(&strategy.Strategy{Rules: []strategy.Rule{{Action: &strategy.Action{Kind: an[i].node.Kind, Params: an[i].node.Params, Left: leafIfNeeded(an[i].node), Right: rightIfNeeded(an[i].node)}}}})
		y, _ := strategy.Marshal(&strategy.Strategy{Rules: []strategy.Rule{{Action: &strategy.Action{Kind: bn[i].node.Kind, Params: bn[i].node.Params, Left: leafIfNeeded(bn[i].node), Right: rightIfNeeded(bn[i].node)}}}})
		if string(x) != string(y) {
			diff++
		}
	}
	return diff
}

func leafIfNeeded(a *strategy.Action) *strategy.Action {
	if a.Left == nil {
		return nil
	}
	return &strategy.Action{Kind: core.ActionSend}
}

func rightIfNeeded(a *strategy.Action) *strategy.Action {
	if a.Right == nil {
		return nil
	}
	return &strategy.Action{Kind: core.ActionSend}
}

// Обёртка в фейк обязана давать именно фейк: правку заголовка поверх подмены
// тела. Одной подмены тела мало — такой сегмент дошёл бы до сервера.
func TestWrapFakeProducesHeaderPlusPayload(t *testing.T) {
	g := newGen(t, packetCaps(), 31)
	leaf := &strategy.Action{Kind: core.ActionSend}
	root := &strategy.Action{Kind: core.ActionSend}
	nr := nodeRef{node: root, depth: 1}
	if !g.applyOp(OpWrapFake, nr) {
		t.Fatal("wrap_fake не применился")
	}
	if root.Kind != core.ActionDuplicate {
		t.Fatalf("корень %s, ожидался duplicate", root.Kind)
	}
	header, ok := root.Left.Params.(*strategy.TamperParams)
	if !ok || header.Field.IsPayload() {
		t.Fatalf("внешняя правка %v, ожидалась правка заголовка", root.Left.Params)
	}
	payload, ok := root.Left.Left.Params.(*strategy.TamperParams)
	if !ok || !payload.Field.IsPayload() {
		t.Fatalf("внутренняя правка %v, ожидалась подмена тела", root.Left.Left.Params)
	}
	if root.Right.Kind != leaf.Kind {
		t.Fatalf("настоящая ветвь %s, ожидалась %s", root.Right.Kind, leaf.Kind)
	}
}

func TestAdaptiveOperatorSelectionFavoursWinners(t *testing.T) {
	g := newGen(t, packetCaps(), 41)
	for i := 0; i < 40; i++ {
		g.RewardMutation(OpParamTweak, true)
		g.RewardMutation(OpSubtree, false)
	}
	counts := map[MutationOp]int{}
	for i := 0; i < 20000; i++ {
		counts[g.selectOp()]++
	}
	if counts[OpParamTweak] <= 3*counts[OpSubtree] {
		t.Fatalf("удачный оператор выбран %d раз, неудачный %d — разница мала",
			counts[OpParamTweak], counts[OpSubtree])
	}
	if counts[OpSubtree] == 0 {
		t.Fatal("неудачный оператор исчез из перебора совсем")
	}
}

func TestMutationStatsDecay(t *testing.T) {
	g := newGen(t, packetCaps(), 43)
	for i := 0; i < opDecayAfter; i++ {
		g.RewardMutation(OpRepeat, true)
	}
	for _, st := range g.MutationStats() {
		if st.Op == OpRepeat && st.Tries >= opDecayAfter {
			t.Fatalf("статистика не затухла: попыток %d", st.Tries)
		}
	}
}

func BenchmarkMutate(b *testing.B) {
	g, err := New(Config{Caps: packetCaps(), Limits: strategy.DefaultLimits(), Rand: rand.New(rand.NewPCG(1, 2))})
	if err != nil {
		b.Fatal(err)
	}
	s, err := strategy.Unmarshal([]byte(portfolioStrategy), strategy.DefaultLimits())
	if err != nil {
		b.Fatal(err)
	}
	s.ID, _ = strategy.ComputeID(s)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := g.MutateOp(s); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRandom(b *testing.B) {
	g, err := New(Config{Caps: packetCaps(), Limits: strategy.DefaultLimits(), Rand: rand.New(rand.NewPCG(3, 4))})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := g.Random(); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzMutateSoundness(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Add(uint64(99), uint64(7))
	caps := packetCaps()
	parent, err := strategy.Unmarshal([]byte(portfolioStrategy), strategy.DefaultLimits())
	if err != nil {
		f.Fatal(err)
	}
	parent.ID, _ = strategy.ComputeID(parent)
	f.Fuzz(func(t *testing.T, s1, s2 uint64) {
		g, err := New(Config{Caps: caps, Limits: strategy.DefaultLimits(), Rand: rand.New(rand.NewPCG(s1, s2))})
		if err != nil {
			t.Fatal(err)
		}
		cur := parent
		for i := 0; i < 32; i++ {
			child, _, err := g.MutateOp(cur)
			if err != nil {
				return
			}
			if err := strategy.Validate(child, strategy.DefaultLimits()); err != nil {
				t.Fatalf("мутация дала невалидную стратегию: %v", err)
			}
			if req := strategy.RequiredCapabilities(child); !caps.Contains(req) {
				t.Fatalf("мутация вышла за возможности: не хватает %v", caps.Missing(req))
			}
			cur = child
		}
	})
}
