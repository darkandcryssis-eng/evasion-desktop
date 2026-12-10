package strategy

import "testing"

func TestFakeVariationStatsCountsAndResets(t *testing.T) {
	SetFakeVariation(true)
	defer SetFakeVariation(false)
	TakeFakeVariationStats()
	for range 20 {
		if _, ok := FakePresetVariant(PresetTLSGoogle); !ok {
			t.Fatal("пресет не найден")
		}
	}
	conns, hosts, lo, hi := TakeFakeVariationStats()
	if conns != 20 || hosts < 1 || lo <= 0 || hi < lo {
		t.Fatalf("сводка: соединений=%d имён=%d длина=%d–%d", conns, hosts, lo, hi)
	}
	if conns, _, _, _ := TakeFakeVariationStats(); conns != 0 {
		t.Fatalf("сводка не обнулилась: %d", conns)
	}
}
