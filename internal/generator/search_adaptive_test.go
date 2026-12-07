package generator

import (
	"context"
	"testing"

	"github.com/fitting-1c/evasion/internal/strategy"
)

// countingEval считает вызовы, чтобы проверить, что повторы не меряются.
type countingEval struct {
	calls map[string]int
}

func (c *countingEval) Fitness(_ context.Context, s *strategy.Strategy) (float64, error) {
	c.calls[s.ID.String()]++
	n := 0
	walkActions(s, func(*strategy.Action) { n++ })
	return float64(n), nil
}

func TestSearchFitnessCacheAvoidsRemeasuring(t *testing.T) {
	eval := &countingEval{calls: map[string]int{}}
	g := newGen(t, fullCaps(), 3)
	s, err := NewSearcher(g, eval, SearchParams{
		Population: 12, Elite: 2, CrossoverRate: 0.5, TournamentK: 3, Generations: 15, FitnessCache: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for id, n := range eval.calls {
		if n > 1 {
			t.Fatalf("стратегия %s измерена %d раз при включённой памяти", id, n)
		}
	}
	if s.Evaluations() != len(eval.calls) {
		t.Fatalf("Evaluations()=%d, уникальных вызовов %d", s.Evaluations(), len(eval.calls))
	}
}

func TestSearchFitnessCacheBounded(t *testing.T) {
	eval := &countingEval{calls: map[string]int{}}
	g := newGen(t, fullCaps(), 4)
	s, err := NewSearcher(g, eval, SearchParams{
		Population: 10, Elite: 1, CrossoverRate: 0.5, TournamentK: 2, Generations: 10, FitnessCache: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.cache) > 8 {
		t.Fatalf("память выросла до %d при пределе 8", len(s.cache))
	}
}

func TestSearchRejectsNegativeCache(t *testing.T) {
	g := newGen(t, fullCaps(), 5)
	if _, err := NewSearcher(g, nodeCountEval{}, SearchParams{
		Population: 4, Elite: 1, TournamentK: 1, FitnessCache: -1,
	}); err == nil {
		t.Fatal("отрицательный размер памяти принят")
	}
}

func TestSearchFeedsMutationOutcomes(t *testing.T) {
	g := newGen(t, fullCaps(), 6)
	s, err := NewSearcher(g, nodeCountEval{}, SearchParams{
		Population: 16, Elite: 2, CrossoverRate: 0, TournamentK: 3, Generations: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	tries := 0
	for _, st := range g.MutationStats() {
		tries += st.Tries
	}
	if tries == 0 {
		t.Fatal("поиск не вернул генератору ни одного исхода мутации")
	}
}
