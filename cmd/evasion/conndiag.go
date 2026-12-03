package main

// Диагностика соединений: где именно провайдер обрывает подключение к сервису.
//
// По каждому TLS-соединению из радиуса видно один из исходов:
//   - ok — после рукопожатия соединение жило, повторов ClientHello не было;
//   - без ответа — браузер повторил ClientHello: ни сервер, ни кто-то ещё не
//     подтвердил его (пакеты погашены на пути);
//   - сброс — пришёл RST. Если TTL сброса не совпадает с TTL ответа сервера на
//     SYN, сброс подделан фильтром провайдера, а не прислан сервером;
//   - зависание — рукопожатие прошло, но данные перестали идти.
//
// Сводка по сервисам пишется в журнал раз в минуту (журнал уходит в
// автоматические отчёты), подробности последних срывов — в state/conndiag.json.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/intercept"
)

const (
	connDiagFile     = "conndiag.json"
	connDiagSettle   = 20 * time.Second // через столько соединение без срыва считается удачным
	connDiagMaxFlows = 4096
	connDiagRecent   = 40
	connDiagInterval = time.Minute
	// connDiagForgedTTL — расхождение TTL сброса и ответа сервера, начиная с
	// которого сброс считается подделанным на пути.
	connDiagForgedTTL = 2
)

// connService — сервис по имени сервера, для сводки.
func connService(sni string) string {
	s := strings.ToLower(sni)
	has := func(parts ...string) bool {
		for _, p := range parts {
			if s == p || strings.HasSuffix(s, "."+p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("googlevideo.com"):
		return "YouTube видео"
	case has("youtube.com", "ytimg.com", "youtu.be", "ggpht.com", "youtubei.googleapis.com", "youtube-nocookie.com"):
		return "YouTube"
	case has("discord.gg", "discord.com", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"):
		return "Discord"
	case has("threads.com", "threads.net"):
		return "Threads"
	case has("instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "fbsbx.com", "ig.me"):
		return "Instagram"
	case has("telegram.org", "t.me", "telegram.me"):
		return "Telegram"
	}
	return "другие"
}

type connDiagFlow struct {
	sni      string
	strategy string
	at       time.Time
	retx     int
	failed   bool
}

type connDiagStats struct {
	Connections int `json:"connections"`
	OK          int `json:"ok"`
	NoReply     int `json:"noReply"`
	Reset       int `json:"reset"`
	ResetForged int `json:"resetForged"`
	Stalled     int `json:"stalled"`
}

type connDiagEvent struct {
	At       time.Time `json:"at"`
	SNI      string    `json:"sni"`
	Kind     string    `json:"kind"`
	Strategy string    `json:"strategy,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

type connDiag struct {
	log  *slog.Logger
	path string
	now  func() time.Time

	mu       sync.Mutex
	flows    map[uint64]*connDiagFlow
	stats    map[string]*connDiagStats
	recent   []connDiagEvent
	synTTL   map[netip.Addr]uint8
	lastLine string
}

func newConnDiag(stateDir string, logger *slog.Logger) *connDiag {
	return &connDiag{log: logger, path: filepath.Join(stateDir, connDiagFile), now: time.Now,
		flows: map[uint64]*connDiagFlow{}, stats: map[string]*connDiagStats{}, synTTL: map[netip.Addr]uint8{}}
}

func (d *connDiag) stat(sni string) *connDiagStats {
	svc := connService(sni)
	st := d.stats[svc]
	if st == nil {
		st = &connDiagStats{}
		d.stats[svc] = st
	}
	return st
}

func (d *connDiag) event(e connDiagEvent) {
	d.recent = append(d.recent, e)
	if len(d.recent) > connDiagRecent {
		d.recent = d.recent[len(d.recent)-connDiagRecent:]
	}
}

func (d *connDiag) hello(flowID uint64, sni string) {
	if d == nil || sni == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if f, ok := d.flows[flowID]; ok {
		// Тот же ClientHello того же соединения ещё раз — браузер не получил
		// подтверждения и повторил: пакеты погашены на пути.
		d.retransmitLocked(f, "")
		return
	}
	if len(d.flows) >= connDiagMaxFlows {
		d.settleLocked(true)
	}
	d.flows[flowID] = &connDiagFlow{sni: sni, at: d.now()}
	d.stat(sni).Connections++
}

func (d *connDiag) applied(flowID uint64, strategy core.StrategyID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if f := d.flows[flowID]; f != nil {
		f.strategy = string(strategy)
	}
	d.mu.Unlock()
}

func (d *connDiag) retransmit(flowID uint64, sni string, strategy core.StrategyID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if f := d.flows[flowID]; f != nil {
		d.retransmitLocked(f, string(strategy))
	}
}

func (d *connDiag) retransmitLocked(f *connDiagFlow, strategy string) {
	f.retx++
	if f.failed {
		return
	}
	f.failed = true
	if strategy == "" {
		strategy = f.strategy
	}
	d.stat(f.sni).NoReply++
	d.event(connDiagEvent{At: d.now(), SNI: f.sni, Kind: "без ответа", Strategy: strategy,
		Detail: "ClientHello не подтверждён — пакеты погашены на пути"})
}

func (d *connDiag) synAck(ip netip.Addr, ttl uint8) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if len(d.synTTL) >= connDiagMaxFlows {
		d.synTTL = map[netip.Addr]uint8{}
	}
	d.synTTL[ip.Unmap()] = ttl
	d.mu.Unlock()
}

// reset — входящий RST к соединению, где недавно был десинк.
func (d *connDiag) reset(sni string, strategy core.StrategyID, remote netip.Addr, ttl uint8) {
	if d == nil || sni == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.stat(sni)
	st.Reset++
	// Сброс относится к самому свежему ещё живому соединению с этим именем.
	var newest *connDiagFlow
	for _, f := range d.flows {
		if f.sni == sni && !f.failed && (newest == nil || f.at.After(newest.at)) {
			newest = f
		}
	}
	if newest != nil {
		newest.failed = true
	}
	detail := fmt.Sprintf("TTL сброса %d", ttl)
	kind := "сброс"
	if want, ok := d.synTTL[remote.Unmap()]; ok {
		diff := int(want) - int(ttl)
		if diff < 0 {
			diff = -diff
		}
		if diff >= connDiagForgedTTL {
			st.ResetForged++
			kind = "сброс провайдером"
			detail = fmt.Sprintf("TTL сброса %d, у сервера %d — сброс прислан фильтром на пути", ttl, want)
		} else {
			detail = fmt.Sprintf("TTL сброса %d совпадает с сервером — сбросил сервер", ttl)
		}
	}
	d.event(connDiagEvent{At: d.now(), SNI: sni, Kind: kind, Strategy: string(strategy), Detail: detail})
	if d.log != nil && kind == "сброс провайдером" {
		d.log.Warn("диагностика: провайдер сбросил соединение", "sni", sni, "подробно", detail)
	}
}

// stall — соединение зависло после рукопожатия.
func (d *connDiag) stall(sni string) {
	if d == nil || sni == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stat(sni).Stalled++
	d.event(connDiagEvent{At: d.now(), SNI: sni, Kind: "зависание", Detail: "рукопожатие прошло, данные перестали идти"})
}

// settleLocked засчитывает удачными соединения без срыва старше connDiagSettle.
func (d *connDiag) settleLocked(all bool) {
	now := d.now()
	for id, f := range d.flows {
		if !all && now.Sub(f.at) < connDiagSettle {
			continue
		}
		if !f.failed {
			d.stat(f.sni).OK++
		}
		delete(d.flows, id)
	}
}

// summary — строка сводки по сервисам за сеанс.
func (d *connDiag) summary() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settleLocked(false)
	names := make([]string, 0, len(d.stats))
	for name := range d.stats {
		names = append(names, name)
	}
	sort.Strings(names)
	var parts []string
	for _, name := range names {
		st := d.stats[name]
		if st.Connections == 0 {
			continue
		}
		part := fmt.Sprintf("%s: подключений %d, удачно %d, без ответа %d", name, st.Connections, st.OK, st.NoReply)
		if st.Reset > 0 {
			part += fmt.Sprintf(", сброс %d (провайдером %d)", st.Reset, st.ResetForged)
		}
		if st.Stalled > 0 {
			part += fmt.Sprintf(", зависло %d", st.Stalled)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

func (d *connDiag) write() {
	d.mu.Lock()
	snap := struct {
		At     time.Time                `json:"at"`
		Stats  map[string]connDiagStats `json:"stats"`
		Recent []connDiagEvent          `json:"recent"`
	}{At: d.now().UTC(), Stats: map[string]connDiagStats{}, Recent: append([]connDiagEvent(nil), d.recent...)}
	for k, v := range d.stats {
		snap.Stats[k] = *v
	}
	d.mu.Unlock()
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(d.path), 0o755)
	_ = os.WriteFile(d.path, data, 0o644)
}

// report пишет сводку в журнал, если она изменилась, и последние срывы.
func (d *connDiag) report() {
	line := d.summary()
	d.write()
	d.mu.Lock()
	changed := line != "" && line != d.lastLine
	d.lastLine = line
	var fresh []connDiagEvent
	cut := d.now().Add(-connDiagInterval)
	for _, e := range d.recent {
		if e.At.After(cut) {
			fresh = append(fresh, e)
		}
	}
	d.mu.Unlock()
	if !changed || d.log == nil {
		return
	}
	d.log.Info("диагностика соединений", "сводка", line)
	// Несколько свежих срывов с подробностями — по ним видно, на каком шаге рвётся.
	for _, e := range fresh[max(0, len(fresh)-5):] {
		d.log.Info("диагностика: срыв", "sni", e.SNI, "что", e.Kind, "стратегия", e.Strategy, "подробно", e.Detail)
	}
}

// diagObserver передаёт события движка и дальше, и в диагностику.
type diagObserver struct {
	next intercept.Observer
	diag *connDiag
}

func (o diagObserver) OnClientHelloSeen(flowID uint64, sni string, assembled bool) {
	o.diag.hello(flowID, sni)
	if o.next != nil {
		o.next.OnClientHelloSeen(flowID, sni, assembled)
	}
}

func (o diagObserver) OnStrategyApplied(flowID uint64, sni string, strategyID core.StrategyID) {
	o.diag.applied(flowID, strategyID)
	if o.next != nil {
		o.next.OnStrategyApplied(flowID, sni, strategyID)
	}
}

func (o diagObserver) OnStrategyFailed(flowID uint64, sni string, strategyID core.StrategyID, reason string) {
	if o.next != nil {
		o.next.OnStrategyFailed(flowID, sni, strategyID, reason)
	}
}

func (o diagObserver) OnPassiveRetransmit(flowID uint64, sni string, target string, strategyID core.StrategyID) {
	o.diag.retransmit(flowID, sni, strategyID)
	if o.next != nil {
		o.next.OnPassiveRetransmit(flowID, sni, target, strategyID)
	}
}
