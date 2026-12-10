package strategy

import "testing"

// coverPresets — варианты cover-пресетов с общим верхним пределом.
var coverPresets = []string{
	PresetTLSCover681,
	PresetTLSCover681Apple,
	PresetTLSCover681Microsoft,
	PresetTLSCover681Yandex,
}

func TestCoverPresetsRegisteredAndSized(t *testing.T) {
	const want = 681
	for _, name := range coverPresets {
		sizes := map[int]bool{}
		for range 24 {
			b, ok := FakePreset(name)
			if !ok || len(b) < want-63 || len(b) > want {
				t.Fatalf("cover %q: ok=%v, length %d outside [%d, %d]", name, ok, len(b), want-63, want)
			}
			sizes[len(b)] = true
		}
		if len(sizes) < 2 {
			t.Fatalf("cover %q has a fixed length", name)
		}
	}
}

// Валидация tcp_overlap принимает каждый cover-пресет: имя есть в реестре.
// Это прямая проверка того, что конфиг с любым из вариантов не будет
// отвергнут при разборе.
func TestTCPOverlapAcceptsAllCoverPresets(t *testing.T) {
	for _, name := range coverPresets {
		p := &TCPOverlapParams{Preset: name}
		if err := p.validate(DefaultLimits()); err != nil {
			t.Fatalf("tcp_overlap отверг cover-пресет %q: %v", name, err)
		}
	}
}

// Все cover-пресеты присутствуют в детерминированном перечне FakePresetNames
// (от него зависит перебор генератором и вывод doctor).
func TestCoverPresetsInNames(t *testing.T) {
	names := make(map[string]bool)
	for _, n := range FakePresetNames() {
		names[n] = true
	}
	for _, name := range coverPresets {
		if !names[name] {
			t.Fatalf("cover-пресет %q отсутствует в FakePresetNames()", name)
		}
	}
}
