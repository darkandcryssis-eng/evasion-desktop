package generator

import (
	"testing"

	"github.com/fitting-1c/evasion/internal/strategy"
)

func payloadTampers(a *strategy.Action, out *[]*strategy.TamperParams) {
	if a == nil {
		return
	}
	if p, ok := a.Params.(*strategy.TamperParams); ok && p.Field.IsPayload() {
		*out = append(*out, p)
	}
	payloadTampers(a.Left, out)
	payloadTampers(a.Right, out)
}

// Фейк тела — ген: генератор и мутация выбирают и готовый пресет, и длину узора.
func TestPayloadFakePresetIsAGene(t *testing.T) {
	g := newGen(t, fullCaps(), 7)
	presets, lengths := 0, 0
	for i := 0; i < 3000 && (presets == 0 || lengths == 0); i++ {
		s, err := g.Random()
		if err != nil {
			continue
		}
		if m, err := g.Mutate(s); err == nil {
			s = m
		}
		var ps []*strategy.TamperParams
		for _, r := range s.Rules {
			payloadTampers(r.Action, &ps)
		}
		for _, p := range ps {
			if (p.Preset == "") == (p.Length == 0) {
				t.Fatalf("у фейка тела должно быть ровно одно из пресета и длины: %+v", p)
			}
			if p.Preset != "" {
				if _, ok := strategy.FakePreset(p.Preset); !ok {
					t.Fatalf("неизвестный пресет %q", p.Preset)
				}
				presets++
			} else {
				lengths++
			}
		}
		if err := strategy.Validate(s, strategy.DefaultLimits()); err != nil {
			t.Fatalf("стратегия невалидна: %v", err)
		}
	}
	if presets == 0 || lengths == 0 {
		t.Fatalf("пресетов %d, узоров %d — ген фейка не перебирается", presets, lengths)
	}
}
