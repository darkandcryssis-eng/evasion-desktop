package coverage

import (
	"math"
	"reflect"
	"testing"
)

func ok(n int) Cell   { return Cell{Success: n, Total: n} }
func fail(n int) Cell { return Cell{Total: n} }

func TestBuild(t *testing.T) {
	m := Matrix{
		Domains:  []string{"open.example", "a.example", "b.example", "c.example", "d.example"},
		Baseline: []Cell{ok(3), fail(3), fail(3), fail(3), fail(3)},
		Strategies: []Strategy{
			{Name: "split", Cells: []Cell{ok(3), ok(3), fail(3), fail(3), fail(3)}},
			{Name: "fake", Cells: []Cell{fail(3), ok(3), ok(3), ok(3), fail(3)}},
			{Name: "disorder", Cells: []Cell{ok(3), fail(3), fail(3), {Success: 2, Total: 3}, fail(3)}},
			{Name: "broken", Cells: []Cell{{Err: "x"}, {Err: "x"}, {Err: "x"}, {Err: "x"}, {Err: "x"}}},
		},
	}
	rep := Build(m)
	if !reflect.DeepEqual(rep.Open, []string{"open.example"}) || len(rep.Blocked) != 4 {
		t.Fatalf("open %v blocked %v", rep.Open, rep.Blocked)
	}
	if rep.Rows[0].Name != "fake" || len(rep.Rows[0].Covered) != 3 {
		t.Fatalf("первая строка %+v", rep.Rows[0])
	}
	if !reflect.DeepEqual(rep.Rows[0].Broken, []string{"open.example"}) {
		t.Fatalf("fake ломает %v", rep.Rows[0].Broken)
	}
	if last := rep.Rows[len(rep.Rows)-1]; last.Name != "broken" || last.Errors != 5 || last.Total != 0 {
		t.Fatalf("последняя строка %+v", last)
	}
	want := []Step{{Name: "fake", Adds: []string{"a.example", "b.example", "c.example"}, Total: 3}}
	if !reflect.DeepEqual(rep.Plan, want) {
		t.Fatalf("набор %+v", rep.Plan)
	}
	if !reflect.DeepEqual(rep.Uncovered, []string{"d.example"}) {
		t.Fatalf("не покрыты %v", rep.Uncovered)
	}
}

func TestGreedyNeedsTwo(t *testing.T) {
	m := Matrix{
		Domains:  []string{"a", "b", "c"},
		Baseline: []Cell{fail(1), fail(1), fail(1)},
		Strategies: []Strategy{
			{Name: "x", Cells: []Cell{ok(1), ok(1), fail(1)}},
			{Name: "y", Cells: []Cell{fail(1), ok(1), ok(1)}},
			{Name: "z", Cells: []Cell{fail(1), fail(1), ok(1)}},
		},
	}
	rep := Build(m)
	if len(rep.Plan) != 2 || rep.Plan[0].Name != "x" || rep.Plan[1].Name != "y" || rep.Plan[1].Total != 3 {
		t.Fatalf("набор %+v", rep.Plan)
	}
	if len(rep.Uncovered) != 0 {
		t.Fatalf("не покрыты %v", rep.Uncovered)
	}
}

func TestTieBrokenByLowerBound(t *testing.T) {
	m := Matrix{
		Domains:  []string{"a", "b"},
		Baseline: []Cell{fail(10), fail(10)},
		Strategies: []Strategy{
			{Name: "lucky", Cells: []Cell{{Success: 2, Total: 3}, fail(3)}},
			{Name: "solid", Cells: []Cell{ok(10), fail(10)}},
		},
	}
	rep := Build(m)
	if rep.Rows[0].Name != "solid" || rep.Plan[0].Name != "solid" {
		t.Fatalf("строки %+v набор %+v", rep.Rows, rep.Plan)
	}
}

func TestWilson(t *testing.T) {
	if Wilson(0, 0) != 0 || Wilson(0, 10) != 0 {
		t.Fatal("нулевые доли")
	}
	if got := Wilson(3, 3); math.Abs(got-0.4385) > 0.001 {
		t.Fatalf("Wilson(3,3) = %v", got)
	}
	if Wilson(28, 30) <= Wilson(3, 3) {
		t.Fatal("28/30 должно быть надёжнее 3/3")
	}
}

func TestEmpty(t *testing.T) {
	rep := Build(Matrix{})
	if rep.Rows == nil || rep.Plan == nil || rep.Uncovered == nil || rep.Open == nil || rep.Blocked == nil {
		t.Fatal("пустой отчёт должен давать пустые списки, а не null в JSON")
	}
}
