package strategy

import (
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
)

func TestFragmentAtShiftValidation(t *testing.T) {
	lim := DefaultLimits()
	cases := []struct {
		name string
		p    FragmentParams
		ok   bool
	}{
		{"shift with at", FragmentParams{At: core.CutBeforeSNI, AtShift: -2}, true},
		{"max shift", FragmentParams{At: core.CutInsideSNI, AtShift: lim.MaxCutShift}, true},
		{"shift over limit", FragmentParams{At: core.CutInsideSNI, AtShift: lim.MaxCutShift + 1}, false},
		{"negative over limit", FragmentParams{At: core.CutInsideSNI, AtShift: -lim.MaxCutShift - 1}, false},
		{"shift without at", FragmentParams{Offset: 5, AtShift: 1}, false},
	}
	for _, c := range cases {
		err := c.p.validate(lim)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, ожидалось ok=%v", c.name, err, c.ok)
		}
	}
	zero := lim
	zero.MaxCutShift = 0
	if err := (&FragmentParams{At: core.CutInsideSNI, AtShift: 1}).validate(zero); err == nil {
		t.Error("при MaxCutShift=0 сдвиг обязан отвергаться")
	}
}

func TestTamperMatchLengthValidation(t *testing.T) {
	lim := DefaultLimits()
	cases := []struct {
		name string
		p    TamperParams
		ok   bool
	}{
		{"twin", TamperParams{Field: FieldPayload, MatchLength: true}, true},
		{"twin with decoy", TamperParams{Field: FieldPayload, MatchLength: true, CloneSNI: "ya.ru"}, true},
		{"twin bad decoy", TamperParams{Field: FieldPayload, MatchLength: true, CloneSNI: "Bad Name"}, false},
		{"twin and length", TamperParams{Field: FieldPayload, MatchLength: true, Length: 10}, false},
		{"twin and preset", TamperParams{Field: FieldPayload, MatchLength: true, Preset: PresetTLSGoogle}, false},
		{"twin on header", TamperParams{Field: FieldIPv4TTL, MatchLength: true}, false},
	}
	for _, c := range cases {
		err := c.p.validate(lim)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v, ожидалось ok=%v", c.name, err, c.ok)
		}
	}
}

func TestNewParamsRoundTrip(t *testing.T) {
	const doc = `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"fragment","params":{"proto":"tcp","at":"sni_ext","at_shift":-1},"left":{"kind":"duplicate","left":{"kind":"tamper","params":{"field":"ipv4_ttl","mode":"replace","value":3},"left":{"kind":"tamper","params":{"field":"payload","mode":"replace","match_length":true,"clone_sni":"ya.ru"},"left":{"kind":"send"}}},"right":{"kind":"send"}},"right":{"kind":"fragment","params":{"proto":"tcp","at":"ext_len","at_shift":1},"left":{"kind":"send"},"right":{"kind":"send"}}}}]}`
	s, err := Unmarshal([]byte(doc), DefaultLimits())
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	out, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Unmarshal(out, DefaultLimits())
	if err != nil {
		t.Fatalf("повторный разбор: %v", err)
	}
	if s.ID != s2.ID {
		t.Fatalf("идентификатор не устойчив: %s != %s", s.ID, s2.ID)
	}
}
