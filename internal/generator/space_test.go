package generator

import (
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

func packetCaps() core.PrimitiveSet {
	return fullCaps().With(core.CapTCPOverlap).With(core.CapMD5Sig).With(core.CapIPv6ExtHeader).With(core.CapFragmentIP)
}

// walk обходит все узлы дерева.
func walk(a *strategy.Action, fn func(*strategy.Action)) {
	if a == nil {
		return
	}
	fn(a)
	walk(a.Left, fn)
	walk(a.Right, fn)
}

// TestRandomCoversExecutorSpace — генератор обязан порождать всё, что умеет
// исполнитель: иначе мутация стратегии из портфеля теряла бы то, за счёт чего
// она работала, и поиск не мог бы к этому вернуться.
func TestRandomCoversExecutorSpace(t *testing.T) {
	caps := packetCaps()
	g := newGen(t, caps, 7)
	seen := map[string]bool{}
	for i := 0; i < 3000; i++ {
		s, err := g.Random()
		if err != nil {
			t.Fatal(err)
		}
		assertSound(t, s, caps)
		walk(s.Rules[0].Action, func(a *strategy.Action) {
			switch a.Kind {
			case core.ActionMD5Sig:
				seen["md5sig"] = true
			case core.ActionIPv6Ext:
				seen["ipv6ext"] = true
			}
			switch p := a.Params.(type) {
			case *strategy.TamperParams:
				switch {
				case p.MatchLength:
					seen["twin"] = true
				case p.Preset == strategy.PresetTLSClone && p.CloneSNI != "":
					seen["clone"] = true
				case p.Preset != "":
					seen["preset"] = true
				}
				if p.Mode == strategy.TamperAutoTTL {
					seen["auto_ttl"] = true
				}
				if p.Field == strategy.FieldTCPSeq && p.Mode == strategy.TamperAdd && p.Value == signedDelta(-10000) {
					seen["badseq"] = true
				}
				if p.Field == strategy.FieldTCPFlags && p.Value == 0x02 {
					seen["syn"] = true
				}
			case *strategy.FragmentParams:
				if p.AtShift != 0 {
					seen["shift"] = true
				}
				if p.DelayMs > 0 {
					seen["delay"] = true
				}
				if p.Proto == strategy.FragTLSRecord {
					seen["tls_record"] = true
				}
				if p.Proto == strategy.FragIP {
					seen["ip"] = true
				}
				if p.At == core.CutSNIExt || p.At == core.CutExtLen {
					seen["new_cut"] = true
				}
			case *strategy.TCPOverlapParams:
				if p.Offset > 0 {
					seen["seqovl"] = true
				}
			}
		})
	}
	for _, want := range []string{"md5sig", "ipv6ext", "twin", "clone", "preset", "auto_ttl", "badseq", "syn",
		"shift", "delay", "tls_record", "ip", "new_cut", "seqovl"} {
		if !seen[want] {
			t.Errorf("за 3000 стратегий ни разу не порождено %s", want)
		}
	}
}

func TestNoIPv6ExtOnIPv4(t *testing.T) {
	caps := packetCaps()
	g, err := New(Config{Caps: caps, Limits: strategy.DefaultLimits(), IPVersion: 4, Rand: newGen(t, caps, 3).rng})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		s, err := g.Random()
		if err != nil {
			t.Fatal(err)
		}
		walk(s.Rules[0].Action, func(a *strategy.Action) {
			if a.Kind == core.ActionIPv6Ext {
				t.Fatal("заголовок расширения IPv6 на IPv4-трафике")
			}
		})
	}
}

func TestSignedDelta(t *testing.T) {
	if got := uint32(1000 + signedDelta(-10000)); got != uint32(1000-10000+1<<32) {
		t.Fatalf("дельта -10000 от 1000 дала %d", got)
	}
	if signedDelta(-10000) != 4294957296 {
		t.Fatalf("дельта -10000 = %d, ожидалось 4294957296 (как в портфеле)", signedDelta(-10000))
	}
}
