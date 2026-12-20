package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Фазы жизненного цикла подпроцесса движка, как их видит интерфейс.
const (
	phaseStopped  = "stopped"
	phaseStarting = "starting"
	phaseRunning  = "running"
	phaseStopping = "stopping"
	phaseFailed   = "failed"
)

const (
	logRingSize = 400
	// logHistorySize — журнал для сохранения в файл: длиннее того, что показано
	// в окне, чтобы в отчёт попали и первые минуты после запуска.
	logHistorySize = 6000
	// stopTimeout — сколько ждать штатной остановки после закрытия stdin,
	// прежде чем убить процесс. Движку нужно закрыть WinDivert, сбросить
	// rtctrack и журналы; обычно это доли секунды.
	stopTimeout = 15 * time.Second
	// readyTimeout — сколько ждать строки запуска (JSON на stdout) перед
	// перезапуском Discord.
	readyTimeout = 30 * time.Second
)

var (
	engineStopTimeout = stopTimeout
	killWaitTimeout   = 5 * time.Second
)

// StartOptions — параметры запуска, которые выбирает интерфейс (профиль).
type StartOptions struct {
	Voice          string `json:"voice"`
	Quic           string `json:"quic"`
	Observe        bool   `json:"observe"`
	RestartDiscord bool   `json:"restartDiscord"`
	// Boost — «сильный обход сразу»: YouTube стартует с сильного профиля
	// (без прогрева автоподбора от базового), а QUIC к целям блокируется,
	// чтобы браузер сразу шёл по TCP с обходом. Автовосстановление работает
	// поверх, как обычно.
	Boost bool `json:"boost"`
	// ServicesOff — сервисы, выключенные на экране «Сервисы», через запятую:
	// discord, youtube, instagram, voice-warp. Их трафик движок не трогает.
	ServicesOff string `json:"servicesOff"`
}

var (
	allowedVoice = map[string]bool{"off": true, "ttl": true, "badsum": true, "ttl-quic": true, "badsum-quic": true}
	allowedQuic  = map[string]bool{"off": true, "block": true, "desync": true, "fake": true}
	allowedOff   = map[string]bool{"discord": true, "youtube": true, "instagram": true, "voice-warp": true}
)

func (o StartOptions) validate() error {
	if !allowedVoice[o.Voice] {
		return fmt.Errorf("недопустимый режим голоса %q", o.Voice)
	}
	if !allowedQuic[o.Quic] {
		return fmt.Errorf("недопустимый режим QUIC %q", o.Quic)
	}
	for _, name := range o.servicesOff() {
		if !allowedOff[name] {
			return fmt.Errorf("неизвестный сервис %q", name)
		}
	}
	return nil
}

func (o StartOptions) servicesOff() []string {
	var out []string
	for _, name := range strings.Split(o.ServicesOff, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// LogLine — строка журнала движка (slog JSON со stderr) в удобном виде.
type LogLine struct {
	At    string `json:"at"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
	Attrs string `json:"attrs"`
}

// GroupStrategy — какая стратегия действует на группу доменов.
type GroupStrategy struct {
	Group    string `json:"group"`
	Strategy string `json:"strategy"`
}

// HelloStats — периодическая сводка «перехват: разбор ClientHello».
type HelloStats struct {
	At          string `json:"at"`
	Complete    int64  `json:"complete"`
	Assembled   int64  `json:"assembled"`
	Skipped     int64  `json:"skipped"`
	Retransmits int64  `json:"retransmits"`
	Reasons     string `json:"reasons"`
}

// EngineState — снимок для интерфейса; отдаётся целиком на каждый опрос.
type EngineState struct {
	Phase      string          `json:"phase"`
	PID        int             `json:"pid"`
	StartedAt  string          `json:"startedAt"`
	Options    StartOptions    `json:"options"`
	Error      string          `json:"error"`
	Filter     string          `json:"filter"`
	QuicMode   string          `json:"quicMode"`
	Strategies []GroupStrategy `json:"strategies"`
	Hello      *HelloStats     `json:"hello"`
	Discord    string          `json:"discord"`
	// Notice — спокойное пояснение состояния, которое проходит само (пропала сеть).
	Notice string    `json:"notice"`
	Logs   []LogLine `json:"logs"`
	// Сторож: число автоподъёмов после внезапного выхода и его сообщение.
	Restarts      int    `json:"restarts"`
	Guard         string `json:"guard"`
	telegramCalls *reportTelegramCalls

	discordProxyStats *reportDiscordProxy
}

// engineManager владеет единственным подпроцессом evasion.exe.
type engineManager struct {
	mu              sync.Mutex
	phase           string
	cmd             *exec.Cmd
	job             *engineProcessJob
	stdin           io.WriteCloser
	done            chan struct{}
	startedAt       time.Time
	opts            StartOptions
	lastErr         string
	offline         bool
	searching       bool
	filter          string
	quicMode        string
	strategies      map[string]string
	hello           *HelloStats
	telegramCalls   *reportTelegramCalls
	discord         string
	discordProxy    string
	discordForce    bool
	logs            []LogLine
	history         []LogLine
	ready           chan struct{}
	online          bool
	driverReady     bool
	stopAsked       bool
	startupTimedOut bool

	discordProxyStats *reportDiscordProxy
	// Сторож (supervisor.go).
	crashedAt time.Time
	reviving  bool
	restarts  int
	guard     string
}

// crashInfo сообщает, что движок внезапно завершился во время работы и ждёт
// автоподъёма.
func (m *engineManager) crashInfo() (time.Time, StartOptions, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phase != phaseFailed || m.crashedAt.IsZero() {
		return time.Time{}, StartOptions{}, false
	}
	return m.crashedAt, m.opts, true
}

// noteRevived отмечает удачный автоподъём (вызывается сразу после start).
func (m *engineManager) noteRevived() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reviving = true
	m.restarts++
	m.guard = fmt.Sprintf("Движок автоматически перезапущен (%d).", m.restarts)
}

// giveUp снимает ожидание автоподъёма и объясняет почему.
func (m *engineManager) giveUp(msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.crashedAt = time.Time{}
	m.reviving = false
	m.guard = msg
}

// resetGuard обнуляет сторожа: пользователь сам запускает или останавливает движок.
func (m *engineManager) resetGuard() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.crashedAt, m.reviving, m.restarts, m.guard = time.Time{}, false, 0, ""
}

func newEngineManager() *engineManager {
	return &engineManager{phase: phaseStopped, strategies: map[string]string{}}
}

func (m *engineManager) active() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.phase == phaseStarting || m.phase == phaseRunning || m.phase == phaseStopping
}

// start поднимает движок. l должен быть уже распакован (extractPayload).
func (m *engineManager) start(l layout, opts StartOptions, gameFlags ...string) error {
	if err := opts.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phase == phaseStarting || m.phase == phaseRunning || m.phase == phaseStopping {
		return errors.New("движок уже запущен")
	}

	quic := opts.Quic
	if opts.Boost && quic == "off" {
		// Сильный режим без QUIC: браузер не уходит в UDP мимо обхода.
		quic = "block"
	}
	args := []string{
		"run", "--mode", "intercept",
		"--config", l.Config,
		"--quic", quic,
		"--voice", opts.Voice,
		"--json",
		"--stop-on-stdin-eof",
	}
	if opts.Boost {
		// Разрез внутри домена без ложных пакетов: с 30.11.2026 у части
		// провайдеров ложные ClientHello гасят соединение, а чистый разрез
		// проходит (видеосерверы на нём работали, сайт и превью на fake — нет).
		args = append(args, "--youtube-profile", "split-sld")
	}
	if off := opts.servicesOff(); len(off) > 0 {
		args = append(args, "--services-off", strings.Join(off, ","))
	}
	// Маршрут Albion включается, только если игра добавлена на вкладке «Игры».
	args = append(args, "--albion-route-games", filepath.Join(l.Base, "game-filter.json"))
	args = append(args, customIPArgs(l.Base)...)
	if strings.TrimSpace(l.RulesBundle) != "" {
		args = append(args, "--rules-bundle", l.RulesBundle)
	}
	if len(gameFlags) > 0 {
		args = append([]string{"run", "--game-only", "--json", "--stop-on-stdin-eof"}, gameFlags...)
	}
	if opts.Observe {
		args = append(args, "--observe")
	}
	cmd := exec.Command(l.Engine, args...)
	cmd.Dir = l.Base
	cmd.Env = append(os.Environ(), "EVASION_ENGINE_IPC=1")
	hideConsole(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("не удалось запустить движок: %w", err)
	}
	job := startEngineProcessJob(cmd)

	m.cmd, m.job, m.stdin = cmd, job, stdin
	m.phase = phaseStarting
	m.startedAt = time.Now()
	m.opts = opts
	m.lastErr, m.filter, m.quicMode, m.discord = "", "", "", ""
	m.offline, m.searching = false, false
	m.discordProxy = ""
	m.discordForce = false
	m.strategies = map[string]string{}
	m.hello = nil
	m.telegramCalls = nil
	m.discordProxyStats = nil
	m.logs = nil
	m.history = nil
	m.stopAsked = false
	m.startupTimedOut, m.driverReady, m.online = false, false, false
	m.crashedAt = time.Time{}
	m.done = make(chan struct{})
	m.ready = make(chan struct{})

	var readers sync.WaitGroup
	readers.Add(2)
	go func() { defer readers.Done(); m.readStdout(stdout) }()
	go func() { defer readers.Done(); m.readStderr(stderr) }()
	go m.wait(cmd, job, &readers)
	return nil
}

// wait ждёт выхода процесса и фиксирует итог.
func (m *engineManager) wait(cmd *exec.Cmd, job *engineProcessJob, readers *sync.WaitGroup) {
	defer job.close()
	// Пайпы надо дочитать до Wait: Wait закрывает их.
	readers.Wait()
	err := cmd.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	wasRunning := m.phase == phaseRunning
	wasReviving := m.reviving
	m.reviving = false
	switch {
	case m.startupTimedOut && !m.stopAsked:
		m.phase = phaseFailed
		m.crashedAt = time.Now()
		m.lastErr = "движок не подтвердил готовность за 30 секунд"
		go clearEngineProxyScript(cmd.Path, cmd.Dir)
	case m.stopAsked && err == nil:
		m.phase = phaseStopped
	case m.stopAsked:
		// Убит по таймауту остановки.
		m.phase = phaseStopped
		go clearEngineProxyScript(cmd.Path, cmd.Dir)
		if m.lastErr == "" {
			m.lastErr = "движок не остановился штатно и был завершён принудительно"
		}
	case err == nil:
		m.phase = phaseStopped
	default:
		m.phase = phaseFailed
		go clearEngineProxyScript(cmd.Path, cmd.Dir)
		if m.lastErr == "" {
			m.lastErr = fmt.Sprintf("движок завершился: %v", err)
		}
		// Упал после успешного старта или во время попытки автоподъёма — кандидат на следующий автоподъём.
		if wasRunning || wasReviving {
			m.crashedAt = time.Now()
		}
	}
	m.cmd, m.job, m.stdin = nil, nil, nil
	select {
	case <-m.ready:
	default:
		close(m.ready)
	}
	close(m.done)
}

func (m *engineManager) takeExpiredStartup(now time.Time) *exec.Cmd {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.phase != phaseStarting || m.cmd == nil || now.Sub(m.startedAt) < readyTimeout {
		return nil
	}
	m.startupTimedOut = true
	m.phase = phaseStopping
	return m.cmd
}

// stop просит движок остановиться (закрытие stdin = Ctrl+C для движка) и ждёт.
func (m *engineManager) stop() error {
	m.mu.Lock()
	m.crashedAt = time.Time{}
	m.reviving = false
	if m.cmd == nil {
		m.mu.Unlock()
		return nil
	}
	m.stopAsked = true
	m.phase = phaseStopping
	cmd, job, stdin, done := m.cmd, m.job, m.stdin, m.done
	m.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	select {
	case <-done:
		return nil
	case <-time.After(engineStopTimeout):
		job.terminate()
		if cmd.Process != nil {
			if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				m.consumeLogLine("принудительная остановка движка не удалась: " + err.Error())
			}
		}
		select {
		case <-done:
			return errors.New("движок не остановился за 15 с и был завершён принудительно")
		case <-time.After(killWaitTimeout):
			return errors.New("движок не завершился после принудительной остановки")
		}
	}
}

// waitReady ждёт строки запуска; false — не дождались (упал или таймаут).
func (m *engineManager) waitReady() bool {
	m.mu.Lock()
	ready, cmd := m.ready, m.cmd
	m.mu.Unlock()
	if ready == nil {
		return false
	}
	select {
	case <-ready:
	case <-time.After(readyTimeout):
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cmd == cmd && m.phase == phaseRunning
}

func (m *engineManager) isVerifiedReady() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.phase == phaseRunning && m.driverReady && m.online
}

func (m *engineManager) setDiscord(msg string) {
	m.mu.Lock()
	m.discord = msg
	m.mu.Unlock()
}

// discordProxyAddress возвращает адрес прокси Discord и признак того, что
// он обязателен (маршрут по умолчанию занят сторонним VPN).
func (m *engineManager) discordProxyAddress() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.discordProxy, m.discordForce
}

// interceptInfo — поля готовности перехвата (stdout).
type interceptInfo struct {
	Filter       string `json:"filter"`
	QUICMode     string `json:"quic_mode"`
	DiscordProxy string `json:"discord_proxy"`
	DiscordForce bool   `json:"discord_proxy_force"`
	Overrides    []struct {
		Group      string `json:"group"`
		StrategyID string `json:"strategy_id"`
	} `json:"overrides"`
}

type engineMessageType string

const (
	engineIPCVersion                   = "1"
	engineStarted    engineMessageType = "interception_ready"
	engineOnline     engineMessageType = "connectivity_ready"
)

type engineMessage struct {
	Version json.RawMessage   `json:"version"`
	Type    engineMessageType `json:"type"`
	Info    *interceptInfo    `json:"info"`
}

func (m *engineManager) readStdout(r io.Reader) {
	dec := json.NewDecoder(r)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			_, _ = io.Copy(io.Discard, r)
			return
		}
		m.consumeEngineMessage(raw)
	}
}

func (m *engineManager) consumeEngineMessage(raw json.RawMessage) {
	var msg engineMessage
	if json.Unmarshal(raw, &msg) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if msg.Version == nil && msg.Type == "" {
		// Older engines still announce startup as an unversioned JSON object.
		var info interceptInfo
		if json.Unmarshal(raw, &info) == nil {
			m.markEngineStarted(info)
		}
		return
	}
	if string(msg.Version) != engineIPCVersion {
		return
	}
	switch msg.Type {
	case engineStarted:
		if msg.Info != nil && m.markEngineStarted(*msg.Info) {
			m.driverReady = true
		}
	case engineOnline:
		if m.phase == phaseRunning && m.driverReady {
			m.online = true
		}
	}
}

func (m *engineManager) markEngineStarted(info interceptInfo) bool {
	if m.phase != phaseStarting || info.Filter == "" {
		return false
	}
	m.filter, m.quicMode = info.Filter, info.QUICMode
	m.discordProxy, m.discordForce = info.DiscordProxy, info.DiscordForce
	for _, o := range info.Overrides {
		if _, ok := m.strategies[o.Group]; !ok {
			m.strategies[o.Group] = o.StrategyID
		}
	}
	m.phase = phaseRunning
	m.reviving = false
	close(m.ready)
	return true
}
func (m *engineManager) readStderr(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		m.consumeLogLine(sc.Text())
	}
}

// consumeLogLine разбирает строку stderr движка. При --json это slog JSON;
// всё остальное (итоговая ошибка `evasion run: ...`, паника) — сырой текст.
func (m *engineManager) consumeLogLine(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	line := LogLine{At: time.Now().Format(time.RFC3339), Level: "TEXT", Msg: text}
	var rec map[string]any
	if strings.HasPrefix(text, "{") && json.Unmarshal([]byte(text), &rec) == nil {
		line = recordToLine(rec)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if line.Msg == "telegram_call_diagnostics" && rec != nil {
		m.telegramCalls = readCallDiagnostics(line.At, rec)
		return
	}
	if line.Msg == "discord_proxy_diagnostics" && rec != nil {
		m.discordProxyStats = readDiscordProxyStats(line.At, rec["hosts"])
		return
	}
	m.logs = append(m.logs, line)
	if len(m.logs) > logRingSize {
		m.logs = m.logs[len(m.logs)-logRingSize:]
	}
	m.keep(line)
	switch {
	case line.Level == "TEXT":
		// main печатает итоговую ошибку команды одной строкой без JSON.
		m.lastErr = strings.TrimPrefix(text, "evasion run: ")
	case m.passingState(line.Msg):
	case line.Level == "ERROR":
		m.lastErr = line.Msg + attrSuffix(line.Attrs)
	}
	if rec == nil {
		return
	}
	switch line.Msg {
	case "стратегия по группе", "стратегия по группе (ротация)":
		g, _ := rec["группа"].(string)
		s, _ := rec["стратегия"].(string)
		if g != "" {
			m.strategies[g] = s
		}
	case "перехват: разбор ClientHello":
		h := &HelloStats{
			At:          line.At,
			Complete:    num(rec["целых_десинк_применим"]),
			Assembled:   num(rec["многосегментных_собрано"]),
			Skipped:     num(rec["многосегментных_пропущено"]),
			Retransmits: num(rec["повторов_clienthello"]),
		}
		h.Reasons, _ = rec["пропущено_причины"].(string)
		m.hello = h
	}
}

// keep дописывает строку в журнал для сохранения. Вызывается под m.mu.
func (m *engineManager) keep(line LogLine) {
	m.history = append(m.history, line)
	if len(m.history) > logHistorySize+logHistorySize/4 {
		m.history = append([]LogLine(nil), m.history[len(m.history)-logHistorySize:]...)
	}
}

// logHistory возвращает копию журнала для сохранения.
func (m *engineManager) logHistory() []LogLine {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]LogLine(nil), m.history...)
}

// note добавляет в журнал строку самой оболочки; ошибкой она не считается.
func (m *engineManager) note(msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	line := LogLine{At: time.Now().Format(time.RFC3339), Level: "INFO", Msg: msg}
	m.logs = append(m.logs, line)
	if len(m.logs) > logRingSize {
		m.logs = m.logs[len(m.logs)-logRingSize:]
	}
	m.keep(line)
}

// passingState отмечает состояния движка, которые проходят сами: потерю сети
// (killswitch) и поиск нового способа обхода. Движок пишет их как ERROR, но
// для человека это не авария, и окно говорит о них спокойно, а не тревогой.
func (m *engineManager) passingState(msg string) bool {
	switch {
	case strings.HasPrefix(msg, "ТРЕВОГА: связность потеряна"):
		m.offline = true
	case strings.HasPrefix(msg, "связность восстановлена"):
		m.offline = false
	case strings.HasPrefix(msg, "полный обвал портфеля"):
		m.searching = true
	case strings.HasPrefix(msg, "обвал портфеля снят"):
		m.searching = false
	default:
		return false
	}
	return true
}

func (m *engineManager) notice() string {
	switch {
	case m.offline:
		return "Интернет пропал. Обход ждёт сеть и продолжит сам"
	case m.searching:
		return "Подбираем способ обхода, это займёт немного времени"
	}
	return ""
}

func attrSuffix(a string) string {
	if a == "" {
		return ""
	}
	return " (" + a + ")"
}

func recordToLine(rec map[string]any) LogLine {
	line := LogLine{}
	line.At, _ = rec["time"].(string)
	line.Level, _ = rec["level"].(string)
	line.Msg, _ = rec["msg"].(string)
	keys := make([]string, 0, len(rec))
	for k := range rec {
		if k == "time" || k == "level" || k == "msg" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, rec[k]))
	}
	line.Attrs = strings.Join(parts, " ")
	return line
}

func num(v any) int64 {
	if f, ok := v.(float64); ok {
		return int64(f)
	}
	return 0
}

func (m *engineManager) snapshot() EngineState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := EngineState{
		Phase:             m.phase,
		Options:           m.opts,
		Error:             m.lastErr,
		Filter:            m.filter,
		QuicMode:          m.quicMode,
		Discord:           m.discord,
		Notice:            m.notice(),
		Logs:              append([]LogLine(nil), m.logs...),
		Restarts:          m.restarts,
		Guard:             m.guard,
		discordProxyStats: m.discordProxyStats,
	}
	if m.cmd != nil && m.cmd.Process != nil {
		st.PID = m.cmd.Process.Pid
	}
	if !m.startedAt.IsZero() {
		st.StartedAt = m.startedAt.Format(time.RFC3339)
	}
	if m.hello != nil {
		h := *m.hello
		st.Hello = &h
	}
	if m.phase == phaseRunning && m.telegramCalls != nil {
		stats := *m.telegramCalls
		st.telegramCalls = &stats
	}
	for g, s := range m.strategies {
		st.Strategies = append(st.Strategies, GroupStrategy{Group: g, Strategy: s})
	}
	sort.Slice(st.Strategies, func(i, j int) bool { return st.Strategies[i].Group < st.Strategies[j].Group })
	return st
}

func (m *engineManager) awaitStartup() error {
	if m.waitReady() {
		return nil
	}
	state := m.snapshot()
	if state.Phase == phaseStarting {
		_ = m.stop()
		return errors.New("движок не подтвердил готовность за 30 секунд")
	}
	if state.Error != "" {
		return errors.New(state.Error)
	}
	return errors.New("движок завершился до подтверждения готовности")
}

// clearEngineProxyScript: движок, завершённый аварийно, не успевает убрать из
// Windows свой сценарий прокси (Instagram и Threads); его снимает отдельный
// короткий запуск. Пока жив другой экземпляр движка, сценарий не трогается.
func clearEngineProxyScript(engine, dir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, "cleanup", "--proxy-script")
	cmd.Dir = dir
	hideConsole(cmd)
	_ = cmd.Run()
}
