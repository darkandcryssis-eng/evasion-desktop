package main

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/generator"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

// Выведение новых профилей YouTube.
//
// Когда ни один готовый профиль не прошёл проверки, автоподбор выводит
// потомков из лучших по счёту профилей (мутация, скрещивание) и проверяет их
// теми же пробами. Принятый потомок становится действующим и запоминается для
// этой сети вместе с тем, какой шаг его дал: в следующий раз этот шаг
// пробуется чаще. Потомки, не прошедшие проверку, больше не проверяются.
const (
	youtubeEvolveFile      = "youtube-evolved.json"
	youtubeEvolveChildren  = 8
	youtubeEvolveKeep      = 4
	youtubeEvolveForget    = 64
	youtubeEvolvePause     = 10 * time.Minute
	youtubeEvolveParents   = 4
	youtubeEvolveMaxFileSz = 1 << 20
	youtubeEvolveMaxNets   = 16
)

var youtubeEvolvedPattern = regexp.MustCompile(`^evo-[0-9a-f]{12}$`)

// Шаги выведения: мутация лучшего, скрещивание лучшего с другим родителем,
// мутация другого родителя.
var youtubeEvolveSteps = []string{"mutate", "cross", "mutate-other"}

func youtubeEvolvedName(id core.StrategyID) string {
	s := id.String()
	if len(s) < 12 {
		return ""
	}
	return "evo-" + s[:12]
}

type youtubeEvolvedEntry struct {
	Name     string          `json:"name"`
	Strategy json.RawMessage `json:"strategy"`
	MS       int64           `json:"ms"`
	At       time.Time       `json:"at"`
}

type youtubeEvolveNetwork struct {
	Updated    time.Time             `json:"updated"`
	Strategies []youtubeEvolvedEntry `json:"strategies,omitempty"`
	Steps      map[string]int        `json:"steps,omitempty"`
	Failed     []core.StrategyID     `json:"failed,omitempty"`
}

type youtubeEvolveDoc struct {
	Networks map[string]youtubeEvolveNetwork `json:"networks"`
}

// youtubeEvolveScore — итог проверки профиля в круге подбора: сколько из трёх
// проверок прошло, сколько это заняло и на каком шаге срывались остальные.
type youtubeEvolveScore struct {
	passed int
	ms     int64
	stages []string
}

func scoreYouTubeEvolve(checks []youtubeCheck) youtubeEvolveScore {
	var s youtubeEvolveScore
	for _, c := range checks {
		if c.OK {
			s.passed++
			s.ms += c.MS
		} else {
			s.stages = append(s.stages, c.Stage)
		}
	}
	return s
}

func (s youtubeEvolveScore) better(o youtubeEvolveScore) bool {
	if s.passed != o.passed {
		return s.passed > o.passed
	}
	return s.ms < o.ms
}

// youtubeUnreachable — все профили срывались ещё до TLS: соединение не
// устанавливается или имя не разрешается. Это блокировка адреса или DNS, и
// никакая форма ClientHello тут не поможет — выводить потомков бессмысленно.
func youtubeUnreachable(scores map[string]youtubeEvolveScore) bool {
	if len(scores) == 0 {
		return false
	}
	for _, s := range scores {
		if len(s.stages) == 0 {
			return false
		}
		for _, stage := range s.stages {
			if stage != "tcp" && stage != "dns" {
				return false
			}
		}
	}
	return true
}

type youtubeEvolver struct {
	path    string
	gen     *generator.Generator
	rng     *rand.Rand
	now     func() time.Time
	lastRun map[string]time.Time
	key     string
	net     youtubeEvolveNetwork
	seen    map[core.StrategyID]bool
	// names — выведенные профили сети, зарегистрированные в mux, от быстрого
	// к медленному.
	names []string
}

func newYouTubeEvolver(dir string) *youtubeEvolver {
	gen, err := generator.New(generator.Config{
		Caps:      packetexec.New().Capabilities(),
		Limits:    strategy.DefaultLimits(),
		IPVersion: 4,
		Rand:      rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())),
	})
	if err != nil {
		return nil
	}
	return &youtubeEvolver{path: filepath.Join(dir, youtubeEvolveFile), gen: gen, rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())),
		now: time.Now, lastRun: map[string]time.Time{}, seen: map[core.StrategyID]bool{}}
}

func (e *youtubeEvolver) read() youtubeEvolveDoc {
	doc := youtubeEvolveDoc{Networks: map[string]youtubeEvolveNetwork{}}
	data, err := os.ReadFile(e.path)
	if err != nil || len(data) > youtubeEvolveMaxFileSz || json.Unmarshal(data, &doc) != nil || doc.Networks == nil {
		return youtubeEvolveDoc{Networks: map[string]youtubeEvolveNetwork{}}
	}
	return doc
}

func (e *youtubeEvolver) save() {
	if e.key == "" {
		return
	}
	doc := e.read()
	e.net.Updated = e.now().UTC()
	doc.Networks[e.key] = e.net
	for len(doc.Networks) > youtubeEvolveMaxNets {
		oldest := ""
		for k, n := range doc.Networks {
			if oldest == "" || n.Updated.Before(doc.Networks[oldest].Updated) {
				oldest = k
			}
		}
		delete(doc.Networks, oldest)
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil || os.MkdirAll(filepath.Dir(e.path), 0o755) != nil {
		return
	}
	tmp := e.path + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil && os.Rename(tmp, e.path) != nil {
		_ = os.Remove(tmp)
	}
}

// restore регистрирует в mux профили, выведенные для сети key, и снимает
// профили прежней сети. Запись, которая не разбирается или не совпадает со
// своим именем, пропускается.
func (e *youtubeEvolver) restore(key string, p *youtubeMux) {
	for _, name := range e.names {
		p.removeChoice(name)
	}
	e.key, e.names, e.net, e.seen = key, nil, youtubeEvolveNetwork{}, map[core.StrategyID]bool{}
	if key == "" {
		return
	}
	saved := e.read().Networks[key]
	for _, id := range saved.Failed {
		e.seen[id] = true
		e.net.Failed = append(e.net.Failed, id)
	}
	e.net.Steps = map[string]int{}
	for _, step := range youtubeEvolveSteps {
		if n := saved.Steps[step]; n > 0 {
			e.net.Steps[step] = min(n, 1000)
		}
	}
	for _, entry := range saved.Strategies {
		s, err := strategy.Unmarshal(entry.Strategy, strategy.DefaultLimits())
		if err != nil {
			continue
		}
		id, err := strategy.ComputeID(s)
		if err != nil || youtubeEvolvedName(id) != entry.Name || !desyncs(s) || p.addChoice(entry.Name, s) != nil {
			continue
		}
		e.seen[id] = true
		e.net.Strategies = append(e.net.Strategies, entry)
	}
	e.order()
}

func (e *youtubeEvolver) order() {
	sort.SliceStable(e.net.Strategies, func(i, j int) bool { return e.net.Strategies[i].MS < e.net.Strategies[j].MS })
	e.names = e.names[:0]
	for _, entry := range e.net.Strategies {
		e.names = append(e.names, entry.Name)
	}
}

// due — выведение для сети не запускалось последние youtubeEvolvePause.
func (e *youtubeEvolver) due(key string) bool {
	now := e.now()
	if last, ok := e.lastRun[key]; ok && now.Sub(last) < youtubeEvolvePause {
		return false
	}
	e.lastRun[key] = now
	return true
}

// step выбирает шаг выведения; шаг, уже давший в этой сети принятого потомка,
// выпадает чаще.
func (e *youtubeEvolver) step() string {
	total := 0
	for _, s := range youtubeEvolveSteps {
		total += 1 + 2*e.net.Steps[s]
	}
	n := e.rng.IntN(total)
	for _, s := range youtubeEvolveSteps {
		n -= 1 + 2*e.net.Steps[s]
		if n < 0 {
			return s
		}
	}
	return youtubeEvolveSteps[0]
}

func (e *youtubeEvolver) breed(step string, parents []*strategy.Strategy) (*strategy.Strategy, error) {
	best := parents[0]
	other := parents[e.rng.IntN(len(parents))]
	switch step {
	case "cross":
		if other != best {
			return e.gen.Crossover(best, other)
		}
		return e.gen.Mutate(best)
	case "mutate-other":
		return e.gen.Mutate(other)
	default:
		return e.gen.Mutate(best)
	}
}

func (e *youtubeEvolver) reject(id core.StrategyID) {
	e.seen[id] = true
	e.net.Failed = append(e.net.Failed, id)
	if n := len(e.net.Failed); n > youtubeEvolveForget {
		e.net.Failed = append([]core.StrategyID(nil), e.net.Failed[n-youtubeEvolveForget:]...)
	}
}

// accept запоминает принятого потомка и возвращает имена вытесненных: в сети
// держится youtubeEvolveKeep самых быстрых, принятый остаётся всегда.
func (e *youtubeEvolver) accept(name string, s *strategy.Strategy, ms int64, step string) []string {
	raw, err := strategy.Marshal(s)
	if err != nil {
		return nil
	}
	if e.net.Steps == nil {
		e.net.Steps = map[string]int{}
	}
	e.net.Steps[step]++
	e.net.Strategies = append(e.net.Strategies, youtubeEvolvedEntry{Name: name, Strategy: raw, MS: ms, At: e.now().UTC()})
	e.order()
	var evicted []string
	for len(e.net.Strategies) > youtubeEvolveKeep {
		i := len(e.net.Strategies) - 1
		if e.net.Strategies[i].Name == name {
			i--
		}
		evicted = append(evicted, e.net.Strategies[i].Name)
		e.net.Strategies = append(e.net.Strategies[:i], e.net.Strategies[i+1:]...)
	}
	e.order()
	return evicted
}

// parents — до youtubeEvolveParents профилей с исполнимой стратегией, от
// лучшего счёта к худшему; без счёта — в порядке перебора.
func (a *youtubeRecovery) evolveParents(scores map[string]youtubeEvolveScore) []*strategy.Strategy {
	names := append(append([]string{}, a.evo.names...), youtubetune.Profiles...)
	sort.SliceStable(names, func(i, j int) bool {
		si, iok := scores[names[i]]
		sj, jok := scores[names[j]]
		if iok != jok {
			return iok
		}
		return iok && si.better(sj)
	})
	var out []*strategy.Strategy
	for _, name := range names {
		if s := a.p.strategyOf(name); s != nil && desyncs(s) {
			out = append(out, s)
			if len(out) == youtubeEvolveParents {
				break
			}
		}
	}
	return out
}

// evolve выводит и проверяет потомков, когда готовые профили не помогли.
// adopted — потомок принят и стал действующим; abort — круг надо прервать.
func (a *youtubeRecovery) evolve(ctx context.Context, old, id, media string, observed bool) (adopted, abort bool) {
	e := a.evo
	if e == nil || e.key == "" || !e.due(e.key) {
		return false, false
	}
	scores := a.takeScores()
	if youtubeUnreachable(scores) {
		if a.log != nil {
			a.log.Info("YouTube: соединение не устанавливается ни на одном профиле — новые способы не выводятся, это блокировка адреса")
		}
		return false, false
	}
	parents := a.evolveParents(scores)
	if len(parents) == 0 {
		return false, false
	}
	if a.log != nil {
		a.log.Info("YouTube: готовые профили не прошли, выводятся новые", "родителей", len(parents))
	}
	defer e.save()
	tested := 0
	for i := 0; i < youtubeEvolveChildren*4 && tested < youtubeEvolveChildren; i++ {
		step := e.step()
		child, err := e.breed(step, parents)
		if err != nil {
			continue
		}
		sid, err := strategy.ComputeID(child)
		if err != nil || e.seen[sid] || !desyncs(child) {
			continue
		}
		name := youtubeEvolvedName(sid)
		if name == "" || a.p.addChoice(name, child) != nil {
			continue
		}
		e.seen[sid] = true
		tested++
		start := time.Now()
		outcome := core.OutcomeOK
		for pass := 0; pass < youtubeScanPasses && outcome == core.OutcomeOK; pass++ {
			_, outcome = a.verify(ctx, name)
		}
		ms := time.Since(start).Milliseconds() / youtubeScanPasses
		if latest, _ := a.p.mediaHost(); ctx.Err() != nil || a.identity() != id || latest != media {
			a.p.removeChoice(name)
			return false, true
		}
		if outcome == core.OutcomeInconclusive {
			// Проверка не дала ответа: потомка не браковать, вывод — в другой раз.
			a.p.removeChoice(name)
			return false, false
		}
		if outcome != core.OutcomeOK {
			a.p.removeChoice(name)
			e.reject(sid)
			continue
		}
		ok, stop, inconclusive := a.adopt(ctx, name, old, id, media, observed)
		if stop {
			a.p.removeChoice(name)
			return false, true
		}
		if inconclusive {
			a.p.removeChoice(name)
			return false, false
		}
		if !ok {
			a.p.removeChoice(name)
			e.reject(sid)
			continue
		}
		for _, gone := range e.accept(name, child, ms, step) {
			a.p.removeChoice(gone)
		}
		if a.log != nil {
			a.log.Info("YouTube: выведенный профиль прошёл проверки и принят", "профиль", name, "шаг", step, "среднее_мс", ms, "проверено_потомков", tested)
		}
		return true, false
	}
	if a.log != nil {
		a.log.Warn("YouTube: ни один выведенный профиль не прошёл проверки", "проверено_потомков", tested)
	}
	return false, false
}
