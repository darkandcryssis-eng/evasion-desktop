package main

import (
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/tlsfake"
	"github.com/fitting-1c/evasion/internal/tlsparse"
)

// Каждый кандидат портфеля обязан строить план на настоящем ClientHello:
// кандидат, которому не хватает точки разреза, на живой сети молча не
// сработал бы, и blockcheck списал бы это на DPI.
func TestStarterCandidatesBuildPlansOnRealHello(t *testing.T) {
	cands, err := starterCandidates()
	if err != nil {
		t.Fatal(err)
	}
	hello := tlsfake.BuildClientHello("rutracker.org")
	ch, err := tlsparse.ParseClientHello(hello)
	if err != nil {
		t.Fatal(err)
	}
	in := desync.Input{
		Direction:     core.DirectionOutbound,
		Payload:       hello,
		Ordinal:       1,
		IsClientHello: true,
		Cuts:          ch.CutPointsWithSNI(nil, []byte("rutracker.org")),
	}
	for _, c := range cands {
		plan, err := desync.BuildPlan(c.Strategy, in)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if len(plan.Ops) == 0 {
			t.Errorf("%s: пустой план", c.Name)
		}
	}
}
