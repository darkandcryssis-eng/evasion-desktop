// Package coverage сводит замеры «домен × стратегия» в отчёт покрытия: какие
// домены закрыты без обхода, сколько из них открывает каждая стратегия и
// какой наименьший набор стратегий открывает их все.
package coverage

import (
	"math"
	"sort"
)

// Cell — замер одного домена: удачные пробы из сделанных. Err — замер не
// состоялся (стратегию не удалось запустить), он не считается ни успехом, ни
// провалом.
type Cell struct {
	Success int    `json:"success"`
	Total   int    `json:"total"`
	Err     string `json:"err,omitempty"`
}

// Open сообщает, что домен открывался в большинстве проб.
func (c Cell) Open() bool { return c.Err == "" && c.Total > 0 && 2*c.Success > c.Total }

// Strategy — замеры одной стратегии; Cells по порядку Matrix.Domains.
type Strategy struct {
	Name  string
	ID    string
	Cells []Cell
}

// Matrix — входные данные отчёта. Baseline и Cells стратегий выровнены по
// Domains.
type Matrix struct {
	Domains    []string
	Baseline   []Cell
	Strategies []Strategy
}

// Row — строка отчёта по стратегии.
type Row struct {
	Name string `json:"name"`
	ID   string `json:"strategy_id,omitempty"`
	// Covered — закрытые без обхода домены, которые стратегия открыла.
	Covered []string `json:"covered"`
	// Broken — домены, открытые без обхода, но закрытые со стратегией:
	// стратегия ломает то, что работало.
	Broken []string `json:"broken,omitempty"`
	// Success/Total — пробы по закрытым доменам; Lower — нижняя граница
	// Уилсона их доли (95%), чтобы 3/3 не обгоняло 28/30.
	Success int     `json:"success"`
	Total   int     `json:"total"`
	Lower   float64 `json:"lower_bound"`
	Errors  int     `json:"errors,omitempty"`
}

// Step — шаг подбора минимального набора.
type Step struct {
	Name  string   `json:"name"`
	Adds  []string `json:"adds"`
	Total int      `json:"covered_total"`
}

// Report — итог по матрице.
type Report struct {
	Domains   int      `json:"domains"`
	Open      []string `json:"open_without_bypass"`
	Blocked   []string `json:"blocked"`
	Rows      []Row    `json:"strategies"`
	Plan      []Step   `json:"minimal_set"`
	Uncovered []string `json:"uncovered"`
}

// Build строит отчёт. Строки отсортированы по числу открытых доменов, затем по
// нижней границе доли, затем по имени.
func Build(m Matrix) Report {
	rep := Report{Domains: len(m.Domains), Open: []string{}, Blocked: []string{}, Rows: []Row{}, Plan: []Step{}, Uncovered: []string{}}
	blocked := make([]bool, len(m.Domains))
	for i, d := range m.Domains {
		if i < len(m.Baseline) && m.Baseline[i].Open() {
			rep.Open = append(rep.Open, d)
			continue
		}
		blocked[i] = true
		rep.Blocked = append(rep.Blocked, d)
	}

	covers := make([][]bool, len(m.Strategies))
	for si, s := range m.Strategies {
		row := Row{Name: s.Name, ID: s.ID, Covered: []string{}}
		covers[si] = make([]bool, len(m.Domains))
		for i, d := range m.Domains {
			if i >= len(s.Cells) {
				break
			}
			c := s.Cells[i]
			if c.Err != "" {
				row.Errors++
				continue
			}
			if !blocked[i] {
				if c.Total > 0 && !c.Open() {
					row.Broken = append(row.Broken, d)
				}
				continue
			}
			row.Success += c.Success
			row.Total += c.Total
			if c.Open() {
				row.Covered = append(row.Covered, d)
				covers[si][i] = true
			}
		}
		row.Lower = Wilson(row.Success, row.Total)
		rep.Rows = append(rep.Rows, row)
	}

	lower := make([]float64, len(rep.Rows))
	for i, r := range rep.Rows {
		lower[i] = r.Lower
	}
	rep.Plan = greedy(m, covers, blocked, lower)
	done := make([]bool, len(m.Domains))
	for _, st := range rep.Plan {
		for _, d := range st.Adds {
			for i, name := range m.Domains {
				if name == d {
					done[i] = true
				}
			}
		}
	}
	for i, d := range m.Domains {
		if blocked[i] && !done[i] {
			rep.Uncovered = append(rep.Uncovered, d)
		}
	}

	sort.SliceStable(rep.Rows, func(i, j int) bool {
		a, b := rep.Rows[i], rep.Rows[j]
		if len(a.Covered) != len(b.Covered) {
			return len(a.Covered) > len(b.Covered)
		}
		if a.Lower != b.Lower {
			return a.Lower > b.Lower
		}
		return a.Name < b.Name
	})
	return rep
}

// greedy набирает стратегии, каждый раз беря ту, что открывает больше всего
// ещё не открытых доменов; при равенстве — с большей нижней границей и с
// меньшим числом сломанных доменов. Жадный выбор даёт набор не больше
// ln(n)+1 от наименьшего и на десятках стратегий работает мгновенно.
func greedy(m Matrix, covers [][]bool, blocked []bool, lower []float64) []Step {
	done := make([]bool, len(m.Domains))
	used := make([]bool, len(m.Strategies))
	total := 0
	plan := []Step{}
	for {
		best, bestGain := -1, 0
		for si := range m.Strategies {
			if used[si] {
				continue
			}
			gain := 0
			for i := range m.Domains {
				if blocked[i] && !done[i] && covers[si][i] {
					gain++
				}
			}
			if gain == 0 {
				continue
			}
			if best < 0 || gain > bestGain || (gain == bestGain && lower[si] > lower[best]) {
				best, bestGain = si, gain
			}
		}
		if best < 0 {
			return plan
		}
		used[best] = true
		step := Step{Name: m.Strategies[best].Name, Adds: []string{}}
		for i, d := range m.Domains {
			if blocked[i] && !done[i] && covers[best][i] {
				done[i] = true
				step.Adds = append(step.Adds, d)
			}
		}
		total += len(step.Adds)
		step.Total = total
		plan = append(plan, step)
	}
}

// Wilson — нижняя граница 95% доверительного интервала Уилсона для доли
// success/total. Ноль проб — ноль.
func Wilson(success, total int) float64 {
	if total <= 0 {
		return 0
	}
	const z = 1.959964
	n := float64(total)
	p := float64(success) / n
	z2 := z * z
	centre := p + z2/(2*n)
	margin := z * math.Sqrt(p*(1-p)/n+z2/(4*n*n))
	return math.Max(0, (centre-margin)/(1+z2/n))
}
