package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/generator"
	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/vantage"
)

// Отбор стратегий Discord живой загрузкой.
//
// Пакет обновления Discord лежит на узле, которым сам клиент пользуется только
// при обновлении, а фильтр провайдера замораживает его так же, как остальные
// узлы Discord. На этом узле каждая стратегия получает назначение в обход
// группы и проверяется настоящей загрузкой: счёт удач решает, какую стратегию
// держать, а из лучших мутацией и скрещиванием выводятся новые. Потомок входит
// в ротацию, только если прошёл все свои загрузки.
const (
	evolveStartDelay    = 40 * time.Second
	evolvePause         = 15 * time.Minute
	evolveTrials        = 3
	evolveChildTrials   = 5
	evolveControlTrials = 4
	evolveChildren      = 6
	evolveKeep          = 6
	evolveTrialBytes    = 256 << 10
	evolveTrialTimeout  = 4 * time.Second
	evolveTrialGap      = 300 * time.Millisecond
	evolveRetryPause    = 2 * time.Minute
	evolveFallbackURL   = "https://discord.com/app"
	evolveUpdatesGrp    = "discord_updates"
	evolveFile          = "evolved.json"
	evolveReferenceGrp  = "discord_cdn"
)

type evolveDocument struct {
	Networks map[string]evolveNetwork `json:"networks"`
}

type evolveNetwork struct {
	Updated    time.Time                       `json:"updated"`
	Strategies []json.RawMessage               `json:"strategies"`
	Scores     map[core.StrategyID]proxy.Score `json:"scores"`
}

type discordEvolver struct {
	provider proxy.MultiGroupProvider
	dial     netbind.DialContextFunc
	log      *slog.Logger
	gen      *generator.Generator
	// minBytes — сколько байт загрузки засчитывается как удача; 0 — ответ
	// должен дойти целиком (запасная цель меньше пакета обновления).
	minBytes     int64
	groups       []string
	evolved      map[core.StrategyID]*strategy.Strategy
	path         string
	watchProbe   probeWatcher
	allowlist    func() bool
	routeCurrent func() bool
	wake         <-chan string
	probeGroup   string
	networkMu    sync.Mutex
	fingerprint  string
}

func discordGroups(provider proxy.MultiGroupProvider) []string {
	var out []string
	for _, rule := range provider.Rules() {
		if strings.HasPrefix(rule.Name, "discord_") && len(rule.StrategyIDs) > 1 {
			out = append(out, rule.Name)
		}
	}
	return out
}

func networkFingerprint() string {
	fingerprint, err := vantage.Fingerprint(vantage.SystemInterfaces())
	if err != nil {
		return ""
	}
	return fingerprint
}

func discordEvolverRouteDial(route netbind.Route, bind func(uint32) netbind.DialContextFunc) netbind.DialContextFunc {
	if !route.Tunnel {
		return (&net.Dialer{}).DialContext
	}
	if route.Physical.Index == 0 || route.Physical.Index == route.Default.Index {
		return nil
	}
	return bind(route.Physical.Index)
}

func discordEvolverRouteCurrent(start netbind.Route, detect func() (netbind.Route, error)) bool {
	current, err := detect()
	return err == nil && current.Tunnel == start.Tunnel &&
		(!start.Tunnel || current.Default.Index == start.Default.Index) &&
		current.Physical.Index == start.Physical.Index
}

func newDiscordEvolver(provider proxy.MultiGroupProvider, dial netbind.DialContextFunc, logger *slog.Logger) *discordEvolver {
	groups := discordGroups(provider)
	if len(groups) == 0 || len(provider.Strategies(evolveReferenceGrp)) < 2 {
		return nil
	}
	gen, err := generator.New(generator.Config{
		Caps:      packetexec.New().Capabilities(),
		Limits:    strategy.DefaultLimits(),
		IPVersion: 4,
		Rand:      rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())),
	})
	if err != nil {
		logger.Warn("отбор стратегий Discord не запущен", "err", err)
		return nil
	}
	return &discordEvolver{
		provider:    provider,
		dial:        dial,
		log:         logger,
		gen:         gen,
		groups:      groups,
		evolved:     make(map[core.StrategyID]*strategy.Strategy),
		path:        filepath.Join(defaultStateDir, evolveFile),
		fingerprint: networkFingerprint(),
	}
}

func (e *discordEvolver) restoreNetwork(fingerprint string) {
	if fingerprint == "" {
		return
	}
	network, ok := e.readDocument().Networks[fingerprint]
	if !ok {
		return
	}
	for _, raw := range network.Strategies {
		s, err := strategy.Unmarshal(raw, strategy.DefaultLimits())
		if err != nil {
			continue
		}
		if id, ok := e.admit(s); ok {
			e.evolved[id] = s
		}
	}
	for id, score := range network.Scores {
		for _, group := range e.groups {
			e.provider.SetScore(group, id, score)
		}
	}
	if len(e.evolved) > 0 {
		e.log.Info("отбор стратегий Discord: восстановлены выведенные для этой сети", "стратегий", len(e.evolved))
	}
}

func (e *discordEvolver) syncNetwork(next string) {
	clear(e.evolved)
	e.minBytes = 0
	e.fingerprint = next
	e.restoreNetwork(next)
}

func (e *discordEvolver) admit(s *strategy.Strategy) (core.StrategyID, bool) {
	var id core.StrategyID
	added := false
	for _, group := range e.groups {
		if got, ok := e.provider.AddStrategy(group, s); ok {
			id, added = got, true
		}
	}
	return id, added
}

func (e *discordEvolver) readDocument() evolveDocument {
	doc := evolveDocument{Networks: map[string]evolveNetwork{}}
	data, err := os.ReadFile(e.path)
	if err != nil {
		return doc
	}
	if json.Unmarshal(data, &doc) != nil || doc.Networks == nil {
		return evolveDocument{Networks: map[string]evolveNetwork{}}
	}
	return doc
}

func (e *discordEvolver) save() {
	fingerprint := e.fingerprint
	if fingerprint == "" || e.probesPaused() {
		return
	}
	network := evolveNetwork{Updated: time.Now().UTC(), Scores: e.provider.Scores(evolveReferenceGrp)}
	ids := make([]core.StrategyID, 0, len(e.evolved))
	for id := range e.evolved {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if raw, err := strategy.Marshal(e.evolved[id]); err == nil {
			network.Strategies = append(network.Strategies, raw)
		}
	}
	doc := e.readDocument()
	doc.Networks[fingerprint] = network
	for len(doc.Networks) > 16 {
		oldest := ""
		for name, item := range doc.Networks {
			if oldest == "" || item.Updated.Before(doc.Networks[oldest].Updated) {
				oldest = name
			}
		}
		delete(doc.Networks, oldest)
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(e.path), 0o755); err != nil {
		return
	}
	tmp := e.path + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		if err := os.Rename(tmp, e.path); err != nil {
			e.log.Warn("отбор стратегий Discord: не удалось сохранить", "err", err)
		}
	}
}

func (e *discordEvolver) run(ctx context.Context) {
	host, ok := e.wait(ctx, evolveStartDelay)
	if !ok {
		return
	}
	for {
		e.networkMu.Lock()
		fingerprint := e.fingerprint
		pause := mobileAllowlistInterval
		retryHost := ""
		if networkFingerprint() != fingerprint {
			pause = rotationSaveInterval
		} else if e.allowlist == nil || !e.allowlist() {
			pause = evolvePause
			next, err := e.runCycle(ctx, host)
			if next != "" {
				e.networkMu.Unlock()
				host = next
				continue
			}
			if err != nil && ctx.Err() == nil {
				e.log.Info("отбор стратегий Discord: круг пропущен", "причина", err.Error())
				pause = evolveRetryPause
				retryHost = host
			}
		}
		e.networkMu.Unlock()
		waitUntil := time.Now().Add(pause)
		host = retryHost
		for time.Now().Before(waitUntil) {
			var next string
			next, ok = e.wait(ctx, min(time.Until(waitUntil), mobileAllowlistInterval))
			if !ok {
				return
			}
			if next != "" {
				host = next
				break
			}
			if networkFingerprint() != fingerprint {
				host = ""
				break
			}
		}
	}
}

func (e *discordEvolver) runCycle(ctx context.Context, host string) (string, error) {
	if host != "" || e.wake == nil {
		return "", e.cycleForHost(ctx, host)
	}
	cycleCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.cycleForHost(cycleCtx, "") }()
	select {
	case next := <-e.wake:
		cancel()
		<-done
		return next, nil
	case err := <-done:
		return "", err
	}
}

func (e *discordEvolver) wait(ctx context.Context, delay time.Duration) (string, bool) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return "", false
	case host := <-e.wake:
		return host, ctx.Err() == nil
	case <-timer.C:
		return "", ctx.Err() == nil
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type evolveResult struct {
	sel          proxy.Selection
	passed       int
	trials       int
	spent        time.Duration
	inconclusive bool
}

func (r evolveResult) better(other evolveResult) bool {
	if r.passed*other.trials != other.passed*r.trials {
		return r.passed*other.trials > other.passed*r.trials
	}
	return r.spent < other.spent
}

func (e *discordEvolver) cycleForHost(ctx context.Context, host string) error {
	if e.dial == nil || (e.routeCurrent != nil && !e.routeCurrent()) {
		return errors.New("маршрут проверки не определён или сменился")
	}
	var target *url.URL
	var err error
	group := evolveReferenceGrp
	urgent := host != ""
	if urgent {
		group = e.provider.GroupForSNI(host)
		if !slices.Contains(e.groups, group) {
			return fmt.Errorf("узел %s вне ротации Discord", host)
		}
		e.probeGroup = group
		defer func() { e.probeGroup = "" }()
		target = e.urgentTarget(ctx, host)
	} else {
		target, err = e.target(ctx)
	}
	if err != nil {
		return err
	}
	host = target.Hostname()

	parents := e.provider.Strategies(group)
	if len(parents) == 0 {
		return fmt.Errorf("в группе %s нет стратегий", group)
	}
	// Контроль без приёма нужен перед выводом потомков. При срочном
	// отборе сначала проверяем готовые стратегии, начиная с действующей.
	measureControl := func() (evolveResult, error) {
		control := e.measureScored(ctx, target, plainStrategy(parents[0].Strategy), evolveControlTrials, false, false)
		if ctx.Err() != nil {
			return control, ctx.Err()
		}
		if control.inconclusive {
			return control, errors.New("контрольная загрузка не дала результата")
		}
		return control, nil
	}
	var control evolveResult
	if urgent {
		e.log.Info("отбор стратегий Discord: срочная проверка", "узел", host, "группа", group)
		active := e.provider.ActiveStrategies()[group]
		for i, sel := range parents {
			if sel.ID == active {
				parents[0], parents[i] = parents[i], parents[0]
				break
			}
		}
	} else {
		control, err = measureControl()
		if err != nil {
			return err
		}
	}

	// Круг 1: счёт каждой стратегии ротации по живым загрузкам.
	var results, inconclusive []evolveResult
	for _, sel := range parents {
		if e.probesPaused() {
			return errors.New("сеть сменилась или включён режим белых списков")
		}
		result := e.measure(ctx, target, sel.Strategy, evolveTrials, urgent)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !result.inconclusive {
			results = append(results, result)
			if urgent && result.passed == evolveTrials {
				e.promote(results[len(results)-1:])
				e.save()
				return nil
			}
		} else {
			inconclusive = append(inconclusive, result)
		}
	}
	sort.SliceStable(results, func(i, j int) bool { return results[i].better(results[j]) })
	if len(results) == 0 {
		return errors.New("проверки стратегий не дали результата")
	}
	if urgent {
		control, err = measureControl()
		if err != nil {
			return err
		}
	}
	// Одиночный срыв бывает и на чистой линии; фильтр считается действующим,
	// когда без приёма срывается большинство загрузок.
	filtered := control.passed*2 < control.trials
	e.log.Info("отбор стратегий Discord: счёт по загрузкам", "узел", host,
		"без_приёма", fmt.Sprintf("%d/%d", control.passed, control.trials), "итог", describeResults(results))
	if !filtered {
		e.promote(append(results, inconclusive...))
		e.save()
		e.log.Info("отбор стратегий Discord: без приёма проходит большинство загрузок, потомки не выводятся")
		return nil
	}

	// Круг 2: потомки двух лучших. Принимается только прошедший все загрузки.
	best, second := results[0], results[0]
	if len(results) > 1 && results[1].passed > 0 {
		second = results[1]
	}
	children := evolveChildren
	if best.passed == 0 {
		// Готовые стратегии не прошли: искать можно только среди потомков,
		// поэтому их выводится больше и от разных родителей.
		children = evolveChildren * 4
		e.log.Warn("отбор стратегий Discord: ни одна готовая стратегия не прошла загрузку, поиск среди потомков", "узел", host)
	}
	accepted := 0
	seen := map[core.StrategyID]bool{}
	for _, result := range results {
		seen[result.sel.ID] = true
	}
	tested := 0
	for i := 0; i < children*5 && tested < children; i++ {
		if e.probesPaused() {
			return errors.New("сеть сменилась или включён режим белых списков")
		}
		if best.passed == 0 {
			best, second = results[i%len(results)], results[(i/len(results)+i+1)%len(results)]
		}
		child, err := e.breed(best.sel.Strategy, second.sel.Strategy, i)
		if err != nil {
			continue
		}
		id, err := strategy.ComputeID(child)
		if err != nil || seen[id] || !desyncs(child) {
			continue
		}
		seen[id] = true
		tested++
		result := e.measure(ctx, target, child, evolveChildTrials, true)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if result.inconclusive {
			result = e.measure(ctx, target, child, evolveChildTrials, true)
			if result.inconclusive {
				return errors.New("проверка потомка не дала результата")
			}
		}
		if result.passed < evolveChildTrials || e.probesPaused() {
			continue
		}
		if e.routeCurrent != nil && !e.routeCurrent() {
			return errors.New("маршрут сменился во время проверки")
		}
		if _, ok := e.admit(child); !ok {
			continue
		}
		e.evolved[id] = child
		for range result.passed {
			e.record(id, true)
		}
		accepted++
		results = append(results, result)
		e.log.Info("отбор стратегий Discord: потомок принят в ротацию",
			"strategy", id, "загрузок", result.passed, "среднее_мс", result.spent.Milliseconds()/int64(result.trials))
		if urgent {
			break
		}
	}
	sort.SliceStable(results, func(i, j int) bool { return results[i].better(results[j]) })
	e.promote(append(results, inconclusive...))
	e.prune()
	e.save()
	if results[0].passed == 0 {
		return fmt.Errorf("ни одна стратегия и ни один из %d потомков не прошли загрузку с %s", tested, host)
	}
	e.log.Info("отбор стратегий Discord: круг завершён", "проверено_потомков", tested, "принято", accepted, "лучшая", results[0].sel.ID)
	return nil
}

// plainStrategy — стратегия с теми же правилами, но без приёма: пакет уходит
// как есть.
func plainStrategy(like *strategy.Strategy) *strategy.Strategy {
	out := &strategy.Strategy{Rules: make([]strategy.Rule, len(like.Rules))}
	for i, rule := range like.Rules {
		rule.Action = &strategy.Action{Kind: core.ActionSend}
		out.Rules[i] = rule
	}
	return out
}

// desyncs сообщает, остался ли в стратегии сам приём: мутация способна
// выродить дерево в простую отправку, а она проходит лишь пока фильтр молчит.
func desyncs(s *strategy.Strategy) bool {
	var walk func(a *strategy.Action) bool
	walk = func(a *strategy.Action) bool {
		if a == nil {
			return false
		}
		switch a.Kind {
		case core.ActionFragment, core.ActionDuplicate, core.ActionTCPOverlap:
			return true
		}
		return walk(a.Left) || walk(a.Right)
	}
	for _, rule := range s.Rules {
		if walk(rule.Action) {
			return true
		}
	}
	return false
}

func describeResults(results []evolveResult) string {
	parts := make([]string, 0, len(results))
	for _, r := range results {
		parts = append(parts, fmt.Sprintf("%.8s %d/%d", r.sel.ID.String(), r.passed, r.trials))
	}
	return strings.Join(parts, ", ")
}

func (e *discordEvolver) breed(best, second *strategy.Strategy, i int) (*strategy.Strategy, error) {
	switch i % 3 {
	case 0:
		return e.gen.Mutate(best)
	case 1:
		if best != second {
			return e.gen.Crossover(best, second)
		}
		return e.gen.Mutate(best)
	default:
		return e.gen.Mutate(second)
	}
}

func (e *discordEvolver) record(id core.StrategyID, ok bool) {
	for _, group := range e.probeGroups() {
		e.provider.Record(group, id, ok)
	}
}

func (e *discordEvolver) probeGroups() []string {
	if e.probeGroup != "" {
		return []string{e.probeGroup}
	}
	return e.groups
}

// promote ставит лучшую по загрузкам стратегию действующей там, где нынешняя
// прошла хуже. Действующую, прошедшую все загрузки, не трогает: смена без
// причины лишь сбивает то, что работает.
func (e *discordEvolver) promote(results []evolveResult) {
	best := results[0]
	if best.trials == 0 || best.passed < best.trials || e.probesPaused() {
		return
	}
	byID := make(map[core.StrategyID]evolveResult, len(results))
	for _, r := range results {
		byID[r.sel.ID] = r
	}
	active := e.provider.ActiveStrategies()
	for _, group := range e.probeGroups() {
		current, measured := byID[active[group]]
		if measured && (current.inconclusive || current.passed == current.trials) {
			continue
		}
		if active[group] != best.sel.ID && e.provider.SetActive(group, best.sel.ID) {
			e.log.Info("отбор стратегий Discord: действующая заменена лучшей по загрузкам",
				"группа", group, "было", active[group], "стало", best.sel.ID)
		}
	}
}

// prune оставляет не больше evolveKeep выведенных стратегий, убирая худшие.
func (e *discordEvolver) prune() {
	if len(e.evolved) <= evolveKeep {
		return
	}
	scores := e.provider.Scores(evolveReferenceGrp)
	ids := make([]core.StrategyID, 0, len(e.evolved))
	for id := range e.evolved {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if a, b := scores[ids[i]].Rate(), scores[ids[j]].Rate(); a != b {
			return a < b
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids[:len(ids)-evolveKeep] {
		removed := true
		for _, group := range e.groups {
			if !e.provider.RemoveStrategy(group, id) {
				removed = false
			}
		}
		if removed {
			delete(e.evolved, id)
		}
	}
}

// measure проверяет стратегию загрузками с узла target. stopOnFail прекращает
// проверку на первом срыве: потомку нужен безупречный счёт.
func (e *discordEvolver) measure(ctx context.Context, target *url.URL, s *strategy.Strategy, trials int, stopOnFail bool) evolveResult {
	return e.measureScored(ctx, target, s, trials, stopOnFail, !stopOnFail)
}

func (e *discordEvolver) measureScored(ctx context.Context, target *url.URL, s *strategy.Strategy, trials int, stopOnFail, record bool) evolveResult {
	host := target.Hostname()
	id, ok := e.provider.SetHostOverride(host, s)
	result := evolveResult{sel: proxy.Selection{Strategy: s, ID: id}}
	if !ok {
		result.inconclusive = true
		return result
	}
	defer e.provider.ClearHostOverride(host)
	for range trials {
		if e.probesPaused() {
			result.inconclusive = true
			return result
		}
		start := time.Now()
		outcome := e.download(ctx, target, id)
		if outcome == core.OutcomeInconclusive || ctx.Err() != nil || e.probesPaused() {
			result.inconclusive = true
			return result
		}
		passed := outcome == core.OutcomeOK
		result.trials++
		result.spent += time.Since(start)
		if passed {
			result.passed++
		}
		if record {
			e.record(id, passed)
		}
		if !passed && stopOnFail {
			break
		}
		if !sleepContext(ctx, evolveTrialGap) {
			result.inconclusive = true
			return result
		}
	}
	return result
}

func (e *discordEvolver) probesPaused() bool {
	return (e.allowlist != nil && e.allowlist()) || (e.routeCurrent != nil && !e.routeCurrent()) ||
		(e.watchProbe != nil && networkFingerprint() != e.fingerprint)
}

func (e *discordEvolver) urgentTarget(ctx context.Context, host string) *url.URL {
	e.minBytes = 0
	switch host {
	case "discord.com":
		target, _ := url.Parse(evolveFallbackURL)
		return target
	case "updates.discord.com":
		target, _ := url.Parse(discordUpdateManifestURL)
		return target
	}
	if strings.HasPrefix(host, "dl.") || strings.Contains(host, ".dl") {
		if manifest, err := e.manifest(ctx); err == nil {
			if raw, err := discordUpdateURL(manifest); err == nil {
				if target, err := url.Parse(raw); err == nil && target.Hostname() == host {
					e.minBytes = discordUpdateMinBytes
					return target
				}
			}
		}
	}
	return &url.URL{Scheme: "https", Host: host, Path: "/"}
}

func (e *discordEvolver) download(ctx context.Context, target *url.URL, id core.StrategyID) (outcome core.Outcome) {
	probe := liveProbe{stage: "tcp", watch: e.watchProbe}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := e.dial(ctx, network, address)
		if err == nil {
			probe.connected(conn)
		}
		return conn, err
	}
	defer func() {
		_, applied := probe.finish()
		if ctx.Err() != nil || applied == "" || applied != id {
			outcome = core.OutcomeInconclusive
		}
	}()
	if e.probeGroup != "" && target.String() == evolveFallbackURL {
		_, ok := discordDownloadCheck(ctx, dial)
		outcome, _ = liveProbeOutcome(ctx, "transfer", nil, true, ok)
		return outcome
	}
	timeout := evolveTrialTimeout
	urgentPackage := e.probeGroup != "" && e.minBytes > 0
	if target.String() == discordUpdateManifestURL || urgentPackage {
		timeout = 7 * time.Second
	}
	readLimit := int64(evolveTrialBytes)
	if urgentPackage {
		readLimit = discordUpdatePackageSize
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if target.Hostname() == discordGatewayHost {
		err := discordGatewayExchange(requestCtx, dial)
		outcome, _ = liveProbeOutcome(ctx, "transfer", err, true, err == nil)
		return outcome
	}
	transport := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, DisableCompression: true, DialContext: dial}
	defer transport.CloseIdleConnections()
	method := http.MethodGet
	if e.probeGroup != "" && target.Path == "/" {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(probe.trace(requestCtx), method, target.String(), nil)
	if err != nil {
		return core.OutcomeInconclusive
	}
	req.Header.Set("Accept-Encoding", "identity")
	if method == http.MethodGet && target.String() != discordUpdateManifestURL {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", readLimit-1))
	}
	resp, err := (&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		probe.mu.Lock()
		stage := probe.stage
		probe.mu.Unlock()
		outcome, _ := liveProbeOutcome(ctx, stage, err, true, false)
		return outcome
	}
	defer resp.Body.Close()
	if method == http.MethodHead {
		outcome, _ = liveProbeOutcome(ctx, "transfer", nil, true, resp.StatusCode < http.StatusInternalServerError)
		return outcome
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnavailableForLegalReasons {
			return core.OutcomeFail
		}
		return core.OutcomeInconclusive
	}
	if target.String() == discordUpdateManifestURL {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err == nil {
			_, err = discordUpdateURL(body)
		}
		outcome, _ = liveProbeOutcome(ctx, "transfer", err, true, err == nil)
		return outcome
	}
	outcome, _ = e.scoreDownload(ctx, resp.Body, readLimit)
	return outcome
}

func (e *discordEvolver) scoreDownload(ctx context.Context, body io.Reader, limit int64) (core.Outcome, core.Reason) {
	n, err := io.Copy(io.Discard, io.LimitReader(body, limit))
	ok := n >= e.minBytes && (e.probeGroup == "" || err == nil)
	if e.minBytes == 0 {
		ok = err == nil && n > 0
	}
	return liveProbeOutcome(ctx, "transfer", err, true, ok)
}

// target возвращает адрес пакета обновления. Узел обязан быть под обходом, а
// манифест — прийти: без него проверять нечем.
func (e *discordEvolver) manifest(ctx context.Context) ([]byte, error) {
	transport := &http.Transport{Proxy: nil, DialContext: e.dial, ForceAttemptHTTP2: true, DisableCompression: true}
	defer transport.CloseIdleConnections()
	requestCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, discordUpdateManifestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("манифест обновления не получен: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("манифест обновления: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("манифест обновления не дочитан: %w", err)
	}
	return body, nil
}

// target выбирает, что качать для счёта. Манифест обновления лежит на узле,
// который фильтр замораживает так же, как пакет, поэтому при срыве манифест
// запрашивается на каждой стратегии группы обновлений по очереди, а если не
// дошёл ни на одной, счёт ведётся по странице discord.com: иначе отбор не
// начался бы именно там, где он нужен.
func (e *discordEvolver) target(ctx context.Context) (*url.URL, error) {
	e.minBytes = discordUpdateMinBytes
	body, err := e.manifest(ctx)
	if err != nil {
		manifestHost := "updates.discord.com"
		for _, sel := range e.provider.Strategies(evolveUpdatesGrp) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var networkErr *net.OpError
			var dnsErr *net.DNSError
			if e.probesPaused() || errors.As(err, &dnsErr) || (errors.As(err, &networkErr) && networkErr.Op == "dial") {
				break
			}
			_, ok := e.provider.SetHostOverride(manifestHost, sel.Strategy)
			if !ok {
				continue
			}
			body, err = e.manifest(ctx)
			e.provider.ClearHostOverride(manifestHost)
			if err == nil {
				break
			}
		}
	}
	raw := evolveFallbackURL
	if err == nil {
		raw, err = discordUpdateURL(body)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		e.log.Warn("отбор стратегий Discord: манифест обновления не получен ни на одной стратегии, счёт по странице discord.com", "err", err)
		raw, e.minBytes = evolveFallbackURL, 0
	}
	target, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	host := target.Hostname()
	sel := e.provider.Select(proxy.ConnMeta{Host: host, SNI: host, Port: 443, IsClientHello: true})
	if sel.Strategy == nil {
		return nil, fmt.Errorf("узел %s вне обхода", host)
	}
	return target, nil
}
