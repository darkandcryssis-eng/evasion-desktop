package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fitting-1c/evasion/internal/coverage"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tlsfake"
)

// maxCoverageDomains — предел числа доменов: каждый домен — пробы под каждой
// стратегией, и сотни доменов растянули бы замер на часы.
const maxCoverageDomains = 200

// hostsMeasurer меряет набор доменов под одной стратегией (nil — без обхода).
type hostsMeasurer interface {
	MeasureHosts(ctx context.Context, cand *strategy.Strategy, hosts []string, probes int) ([]int, error)
}

// coverageCommand — отчёт покрытия: домены × стратегии стартового портфеля.
func coverageCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	var (
		probes     = fs.Int("probes", 3, "сколько проб на домен под каждой стратегией")
		timeout    = fs.Duration("timeout", blockProbeTimeout, "предел одной пробы (например 5s)")
		domainFile = fs.String("domains", "", "файл со списком доменов, по одному в строке (# — комментарий)")
		only       = fs.String("strategies", "", "через запятую: мерить только эти стратегии портфеля")
		jsonOut    = fs.Bool("json", false, "машинно-читаемый вывод")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw := fs.Args()
	if *domainFile != "" {
		list, err := readDomainFile(*domainFile)
		if err != nil {
			return err
		}
		raw = append(raw, list...)
	}
	hosts, err := normalizeDomains(raw)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("укажите домены: evasion coverage <host>... [--domains файл] [--probes N] [--strategies a,b] [--json]")
	}
	if *probes < 1 {
		return fmt.Errorf("число проб должно быть положительным, получено %d", *probes)
	}
	if *timeout < time.Second {
		return fmt.Errorf("--timeout должен быть не меньше 1s, получено %s", *timeout)
	}
	cands, err := starterCandidates()
	if err != nil {
		return err
	}
	if cands, err = pickCandidates(cands, *only); err != nil {
		return err
	}
	if elev, checked := elevated(); checked && !elev {
		return fmt.Errorf("coverage измеряет через перехват и требует прав администратора (драйвер WinDivert)")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		return fmt.Errorf("coverage измеряет внешним curl, но он не найден в PATH: %w", err)
	}

	logger := newLogger(os.Stderr, *jsonOut)
	m := &liveMeasurer{probeTimeout: *timeout, logger: logger}
	rep := coverage.Build(runCoverage(ctx, m, cands, hosts, *probes, logger))
	if *jsonOut {
		return writeJSON(os.Stdout, struct {
			Probes int `json:"probes"`
			coverage.Report
		}{Probes: *probes, Report: rep})
	}
	printCoverage(os.Stdout, rep, hosts)
	return ctx.Err()
}

// runCoverage меряет базовую линию и каждого кандидата по всем доменам.
// Ошибка запуска кандидата попадает в его ячейки, а не прерывает отчёт.
func runCoverage(ctx context.Context, m hostsMeasurer, cands []blockCandidate, hosts []string, probes int, log *slog.Logger) coverage.Matrix {
	mx := coverage.Matrix{Domains: hosts}
	cells := func(cand *strategy.Strategy) []coverage.Cell {
		out := make([]coverage.Cell, len(hosts))
		got, err := m.MeasureHosts(ctx, cand, hosts, probes)
		for i := range out {
			switch {
			case err != nil:
				out[i] = coverage.Cell{Err: err.Error()}
			case ctx.Err() != nil:
				out[i] = coverage.Cell{Err: "прервано"}
			default:
				out[i] = coverage.Cell{Success: got[i], Total: probes}
			}
		}
		return out
	}
	steps := itoa(len(cands) + 1)
	log.Info("измеряю", "шаг", "1/"+steps, "что", "base", "доменов", len(hosts))
	mx.Baseline = cells(nil)
	for i, c := range cands {
		s := coverage.Strategy{Name: c.Name}
		if c.Strategy != nil {
			s.ID = c.Strategy.ID.String()
		}
		if ctx.Err() != nil {
			s.Cells = make([]coverage.Cell, len(hosts))
			for j := range s.Cells {
				s.Cells[j] = coverage.Cell{Err: "прервано"}
			}
		} else {
			log.Info("измеряю", "шаг", itoa(i+2)+"/"+steps, "что", c.Name)
			s.Cells = cells(c.Strategy)
		}
		mx.Strategies = append(mx.Strategies, s)
	}
	return mx
}

func pickCandidates(cands []blockCandidate, only string) ([]blockCandidate, error) {
	if strings.TrimSpace(only) == "" {
		return cands, nil
	}
	byName := make(map[string]blockCandidate, len(cands))
	names := make([]string, 0, len(cands))
	for _, c := range cands {
		byName[c.Name] = c
		names = append(names, c.Name)
	}
	var out []blockCandidate
	seen := map[string]bool{}
	for _, n := range strings.Split(only, ",") {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		c, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("стратегии %q нет в портфеле; есть: %s", n, strings.Join(names, ", "))
		}
		seen[n] = true
		out = append(out, c)
	}
	return out, nil
}

func readDomainFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("список доменов: %w", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("список доменов %s: %w", path, err)
	}
	return out, nil
}

// normalizeDomains приводит имена к нижнему регистру, снимает схему, путь и
// завершающую точку, убирает повторы. Имя, которое нельзя подставить в curl и
// SNI как есть, — ошибка, а не молчаливый пропуск.
func normalizeDomains(raw []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		d := strings.ToLower(strings.TrimSpace(r))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
		if i := strings.IndexAny(d, "/:?"); i >= 0 {
			d = d[:i]
		}
		d = strings.TrimSuffix(d, ".")
		if !tlsfake.ValidHostName(d) {
			return nil, fmt.Errorf("домен %q: нужно имя из латинских букв, цифр, точек и дефисов (IDN — в punycode)", r)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) > maxCoverageDomains {
		return nil, fmt.Errorf("доменов %d, предел %d", len(out), maxCoverageDomains)
	}
	return out, nil
}

func printCoverage(w io.Writer, rep coverage.Report, hosts []string) {
	fmt.Fprintf(w, "доменов: %d, открыты без обхода: %d, закрыты: %d\n\n", rep.Domains, len(rep.Open), len(rep.Blocked))

	tw := tabwriter.NewWriter(w, 2, 8, 2, ' ', 0)
	fmt.Fprintf(tw, "  #\tстратегия\tоткрыла\tпробы\tнадёжность\tломает\n")
	for i, r := range rep.Rows {
		broken := "—"
		if len(r.Broken) > 0 {
			broken = strings.Join(r.Broken, " ")
		}
		probesCell := fmt.Sprintf("%d/%d", r.Success, r.Total)
		if r.Errors > 0 && r.Total == 0 {
			probesCell = "ошибка"
		}
		fmt.Fprintf(tw, "  %d\t%s\t%d/%d\t%s\t%d%%\t%s\n", i+1, r.Name, len(r.Covered), len(rep.Blocked), probesCell, int(r.Lower*100+0.5), broken)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nнадёжность — нижняя граница доли удачных проб (95%, Уилсон) по закрытым доменам.")

	if len(rep.Blocked) > 0 {
		fmt.Fprintln(w, "\nнаименьший набор стратегий:")
		if len(rep.Plan) == 0 {
			fmt.Fprintln(w, "  ни одна стратегия не открыла закрытые домены")
		}
		for i, st := range rep.Plan {
			fmt.Fprintf(w, "  %d. %s: +%d (%d/%d) %s\n", i+1, st.Name, len(st.Adds), st.Total, len(rep.Blocked), strings.Join(st.Adds, " "))
		}
		if len(rep.Uncovered) > 0 {
			fmt.Fprintf(w, "  не открыла ни одна: %s\n", strings.Join(rep.Uncovered, " "))
		}
	}

	covered := make([]map[string]bool, len(rep.Rows))
	for i, r := range rep.Rows {
		covered[i] = map[string]bool{}
		for _, d := range r.Covered {
			covered[i][d] = true
		}
	}
	open := map[string]bool{}
	for _, d := range rep.Open {
		open[d] = true
	}
	fmt.Fprintln(w, "\nматрица (+ открыт, - закрыт, = открыт и без обхода; столбцы — номера из таблицы):")
	tw = tabwriter.NewWriter(w, 1, 8, 1, ' ', 0)
	fmt.Fprint(tw, "  домен\tbase")
	for i := range rep.Rows {
		fmt.Fprintf(tw, "\t%d", i+1)
	}
	fmt.Fprintln(tw)
	for _, d := range hosts {
		base := "-"
		if open[d] {
			base = "+"
		}
		fmt.Fprintf(tw, "  %s\t%s", d, base)
		for i, r := range rep.Rows {
			mark := "-"
			switch {
			case open[d] && !contains(r.Broken, d):
				mark = "="
			case covered[i][d]:
				mark = "+"
			}
			fmt.Fprintf(tw, "\t%s", mark)
		}
		fmt.Fprintln(tw)
	}
	tw.Flush()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
