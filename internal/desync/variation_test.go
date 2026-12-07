package desync

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tlsfake"
	"github.com/fitting-1c/evasion/internal/tlsparse"
)

func parsedHello(t *testing.T, name string) Input {
	t.Helper()
	hello := tlsfake.BuildClientHello(name)
	ch, err := tlsparse.ParseClientHello(hello)
	if err != nil {
		t.Fatal(err)
	}
	in := outboundHello(string(hello))
	in.Cuts = ch.CutPoints(nil)
	return in
}

func TestCutShiftMovesStructuralPoint(t *testing.T) {
	in := helloWithCuts("ABCDEFGH", core.CutPoint{Kind: core.CutInsideSNI, Offset: 4})
	for _, c := range []struct {
		shift int
		want  []string
	}{
		{-2, []string{"AB", "CDEFGH"}},
		{2, []string{"ABCDEF", "GH"}},
	} {
		s := clientHelloRule(fragment(strategy.FragmentParams{At: core.CutInsideSNI, AtShift: c.shift}, send(), send()))
		plan, err := BuildPlan(s, in)
		if err != nil {
			t.Fatalf("shift %d: %v", c.shift, err)
		}
		if got := realPayloads(plan); len(got) != 2 || got[0] != c.want[0] || got[1] != c.want[1] {
			t.Fatalf("shift %d: %q, ожидалось %q", c.shift, got, c.want)
		}
	}
	s := clientHelloRule(fragment(strategy.FragmentParams{At: core.CutInsideSNI, AtShift: 4}, send(), send()))
	if _, err := BuildPlan(s, in); !errors.Is(err, ErrCutUnavailable) {
		t.Fatalf("сдвиг на границу части: %v, ожидалась ErrCutUnavailable", err)
	}
}

// Фейк-двойник: та же длина и позиция, что у части, но имени цели в нём нет.
func TestTwinFakeMatchesPartGeometry(t *testing.T) {
	in := parsedHello(t, "discord.com")
	ttl := strategy.TamperParams{Field: strategy.FieldIPv4TTL, Mode: strategy.TamperReplace, Value: 3}
	twin := strategy.TamperParams{Field: strategy.FieldPayload, Mode: strategy.TamperReplace, MatchLength: true, CloneSNI: "ya.ru"}
	part := func() *strategy.Action { return duplicate(tamper(ttl, tamper(twin, send())), send()) }
	s := clientHelloRule(fragment(strategy.FragmentParams{At: core.CutInsideSNI}, part(), part()))
	if err := strategy.Validate(s, strategy.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(s, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Ops) != 4 {
		t.Fatalf("операций %d, ожидалось 4", len(plan.Ops))
	}
	var real []byte
	for i := 0; i < 4; i += 2 {
		fake, orig := plan.Ops[i], plan.Ops[i+1]
		if fake.Kind != OpSendFake || orig.Kind != OpSendReal {
			t.Fatalf("пара %d: %s/%s", i/2, fake.Kind, orig.Kind)
		}
		if len(fake.Payload) != len(orig.Payload) || fake.StreamOffset != orig.StreamOffset {
			t.Fatalf("пара %d: двойник %d байт @%d, часть %d байт @%d", i/2,
				len(fake.Payload), fake.StreamOffset, len(orig.Payload), orig.StreamOffset)
		}
		if bytes.Equal(fake.Payload, orig.Payload) {
			t.Fatalf("пара %d: двойник совпал с настоящей частью", i/2)
		}
		real = append(real, orig.Payload...)
	}
	if !bytes.Equal(real, in.Payload) {
		t.Fatal("настоящие части не складываются в ClientHello")
	}
}

func TestTwinFakeWithoutClientHelloIsZeroFilled(t *testing.T) {
	ttl := strategy.TamperParams{Field: strategy.FieldIPv4TTL, Mode: strategy.TamperReplace, Value: 3}
	twin := strategy.TamperParams{Field: strategy.FieldPayload, Mode: strategy.TamperReplace, MatchLength: true}
	s := clientHelloRule(duplicate(tamper(ttl, tamper(twin, send())), send()))
	big := bytes.Repeat([]byte{'x'}, 4000)
	plan, err := BuildPlan(s, outboundHello(string(big)))
	if err != nil {
		t.Fatal(err)
	}
	fake := plan.Ops[0].Payload
	if len(fake) != len(big) {
		t.Fatalf("двойник %d байт, ожидалось %d", len(fake), len(big))
	}
	if bytes.Contains(fake, []byte("xxxx")) {
		t.Fatal("двойник несёт байты настоящей нагрузки")
	}
}
