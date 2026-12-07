package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/coverage"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// tableMeasurer отвечает по таблице «стратегия → открытые домены».
type tableMeasurer struct {
	names map[*strategy.Strategy]string
	open  map[string][]string
	fail  string
}

func (m tableMeasurer) MeasureHosts(_ context.Context, cand *strategy.Strategy, hosts []string, probes int) ([]int, error) {
	name := "base"
	if cand != nil {
		name = m.names[cand]
	}
	if name == m.fail {
		return nil, errors.New("windivert недоступен")
	}
	out := make([]int, len(hosts))
	for i, h := range hosts {
		for _, o := range m.open[name] {
			if o == h {
				out[i] = probes
			}
		}
	}
	return out, nil
}

func TestRunCoverage(t *testing.T) {
	cands, err := starterCandidates()
	if err != nil {
		t.Fatal(err)
	}
	cands, err = pickCandidates(cands, "split-sni, fake-ttl-6,disorder-sni")
	if err != nil {
		t.Fatal(err)
	}
	names := map[*strategy.Strategy]string{}
	for _, c := range cands {
		names[c.Strategy] = c.Name
	}
	m := tableMeasurer{names: names, fail: "disorder-sni", open: map[string][]string{
		"base":       {"ya.ru"},
		"split-sni":  {"ya.ru", "rutracker.org"},
		"fake-ttl-6": {"ya.ru", "rutracker.org", "x.com"},
	}}
	hosts := []string{"ya.ru", "rutracker.org", "x.com", "linkedin.com"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rep := coverage.Build(runCoverage(context.Background(), m, cands, hosts, 2, log))

	if rep.Rows[0].Name != "fake-ttl-6" || len(rep.Rows[0].Covered) != 2 {
		t.Fatalf("первая строка %+v", rep.Rows[0])
	}
	if len(rep.Plan) != 1 || rep.Plan[0].Name != "fake-ttl-6" {
		t.Fatalf("набор %+v", rep.Plan)
	}
	if !reflect.DeepEqual(rep.Uncovered, []string{"linkedin.com"}) {
		t.Fatalf("не покрыты %v", rep.Uncovered)
	}
	if last := rep.Rows[len(rep.Rows)-1]; last.Name != "disorder-sni" || last.Errors != len(hosts) {
		t.Fatalf("ошибка кандидата не учтена: %+v", last)
	}

	var buf bytes.Buffer
	printCoverage(&buf, rep, hosts)
	out := buf.String()
	for _, want := range []string{"закрыты: 3", "1. fake-ttl-6: +2 (2/3)", "не открыла ни одна: linkedin.com", "ошибка"} {
		if !strings.Contains(out, want) {
			t.Errorf("в отчёте нет %q:\n%s", want, out)
		}
	}
}

func TestPickCandidatesUnknown(t *testing.T) {
	cands, _ := starterCandidates()
	if _, err := pickCandidates(cands, "nope"); err == nil {
		t.Fatal("неизвестная стратегия принята")
	}
	all, _ := pickCandidates(cands, " ")
	if len(all) != len(cands) {
		t.Fatal("пустой фильтр должен оставлять весь портфель")
	}
}

func TestNormalizeDomains(t *testing.T) {
	got, err := normalizeDomains([]string{"https://YouTube.com/watch?v=1", "youtube.com.", "ya.ru:443"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"youtube.com", "ya.ru"}) {
		t.Fatalf("домены %v", got)
	}
	for _, bad := range []string{"a b.com", "сайт.рф", "a.com\n!b.com", ""} {
		if _, err := normalizeDomains([]string{bad}); err == nil {
			t.Errorf("%q принят", bad)
		}
	}
}

func TestReadDomainFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.txt")
	if err := os.WriteFile(path, []byte("# список\nya.ru\n\n  x.com # соцсеть\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readDomainFile(path)
	if err != nil || !reflect.DeepEqual(got, []string{"ya.ru", "x.com"}) {
		t.Fatalf("%v %v", got, err)
	}
}
