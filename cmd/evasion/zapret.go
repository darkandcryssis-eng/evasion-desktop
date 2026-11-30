package main

// Режим zapret: обход TCP/QUIC для YouTube, Discord и Instagram делает движок
// winws2 из сборки flowseal/zapret-discord-youtube (MIT), а не собственный
// десинк Evasion. У части провайдеров (с 30.11.2026) собственный десинк перестал
// проходить, а стратегии zapret, которые сообщество обновляет под каждое
// изменение ТСПУ, работают. Evasion при этом отдаёт winws2 весь TCP к HTTPS-
// портам и UDP/443 (два перехватчика на одних пакетах мешают друг другу), а
// сам ведёт голос Discord, Telegram, игры и свои списки IP.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	zapretStateFile = "zapret.json"
	// zapretWarmup — сколько ждать после запуска winws2, прежде чем проверять:
	// драйвер и фильтр поднимаются за доли секунды.
	zapretWarmup = 700 * time.Millisecond
	// zapretProbeTimeout — бюджет одной проверки TLS.
	zapretProbeTimeout = 4 * time.Second
	// zapretRecheck — как часто проверять, что выбранная стратегия ещё работает.
	zapretRecheck = 2 * time.Minute
)

// zapretProbeHosts — что проверяется после запуска стратегии. YouTube (сайт и
// превью) и чат Discord — то, что чаще всего ломается.
var zapretProbeHosts = []string{"www.youtube.com", "i.ytimg.com", "gateway.discord.gg"}

// zapretStrategy — одна стратегия: имя файла .bat и аргументы winws2.
type zapretStrategy struct {
	Name string
	Args []string
}

// loadZapretStrategies читает стратегии из dir/strategies/*.bat. general.bat
// первым, дальше по имени — тот же порядок, в котором их пробуют вручную.
func loadZapretStrategies(dir string) ([]zapretStrategy, error) {
	files, err := filepath.Glob(filepath.Join(dir, "strategies", "*.bat"))
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool {
		a, b := filepath.Base(files[i]), filepath.Base(files[j])
		if (a == "general.bat") != (b == "general.bat") {
			return a == "general.bat"
		}
		return a < b
	})
	var out []zapretStrategy
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		args, err := parseZapretBat(string(data), dir)
		if err != nil || len(args) == 0 {
			continue
		}
		out = append(out, zapretStrategy{Name: strings.TrimSuffix(filepath.Base(f), ".bat"), Args: args})
	}
	if len(out) == 0 {
		return nil, errors.New("zapret: стратегии не найдены")
	}
	return out, nil
}

// parseZapretBat достаёт аргументы winws2 из .bat flowseal: строки после
// `winws2.exe"` с продолжениями `^`, переменные путей подставлены. Голос
// Discord и игровые порты убираются: их ведёт сам Evasion.
func parseZapretBat(bat, dir string) ([]string, error) {
	i := strings.Index(bat, `winws2.exe"`)
	if i < 0 {
		return nil, errors.New("нет запуска winws2")
	}
	body := bat[i+len(`winws2.exe"`):]
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cont := strings.HasSuffix(line, "^")
		b.WriteString(strings.TrimSuffix(line, "^"))
		b.WriteByte(' ')
		if !cont {
			break
		}
	}
	slash := func(s string) string { return filepath.Join(dir, s) + string(filepath.Separator) }
	cmdline := strings.NewReplacer(
		"%BIN%", slash("bin"),
		"%LISTS%", slash("lists"),
		"%LUA%", slash("lua"),
		"%GameFilterTCP%", "12",
		"%GameFilterUDP%", "12",
		"%GameFilter%", "12",
	).Replace(b.String())
	if strings.Contains(cmdline, "%") {
		return nil, fmt.Errorf("неизвестная переменная в %q", cmdline)
	}
	tokens := splitArgs(cmdline)
	// Профили разделены --new; профиль голоса Discord выбрасываем целиком.
	var out, section []string
	flush := func() {
		if len(section) == 0 {
			return
		}
		voice := false
		for _, t := range section {
			if strings.HasPrefix(t, "--filter-udp=19294") || strings.HasPrefix(t, "--name=Discord Voice") {
				voice = true
			}
		}
		switch {
		case !voice:
			out = append(out, section...)
		case section[len(section)-1] != "--new" && len(out) > 0 && out[len(out)-1] == "--new":
			// Последний профиль выброшен — разделитель перед ним лишний.
			out = out[:len(out)-1]
		}
		section = nil
	}
	for _, t := range tokens {
		switch {
		case strings.HasPrefix(t, "--wf-udp-out="):
			t = "--wf-udp-out=443"
		case strings.HasPrefix(t, "--wf-tcp-out="):
			t = strings.TrimSuffix(strings.ReplaceAll(t, ",12,", ","), ",12")
		}
		section = append(section, t)
		if t == "--new" {
			flush()
		}
	}
	flush()
	return out, nil
}

// splitArgs делит командную строку на аргументы; кавычки группируют и
// снимаются (как у cmd для аргументов вида --hostlist="C:\a b\list.txt").
func splitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	quoted, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			quoted, has = !quoted, true
		case (r == ' ' || r == '\t') && !quoted:
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

// prepareZapretLists создаёт пользовательские списки, на которые ссылаются
// стратегии: в list-general-user — домены, которые Evasion отдаёт zapret
// сверх списка flowseal (Instagram, Telegram Web).
func prepareZapretLists(dir string, extra []string) error {
	lists := filepath.Join(dir, "lists")
	if err := os.MkdirAll(lists, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"ipset-exclude-user.txt", "list-exclude-user.txt"} {
		p := filepath.Join(lists, name)
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(p, []byte("domain.example.abc\n"), 0o644); err != nil {
				return err
			}
		}
	}
	return os.WriteFile(filepath.Join(lists, "list-general-user.txt"), []byte(strings.Join(extra, "\n")+"\n"), 0o644)
}

// zapretExtraDomains — домены групп конфига, которых нет в списках flowseal:
// Instagram и Telegram Web. YouTube и Discord там уже есть.
func zapretExtraDomains(groups map[string][]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range groups["instagram"] {
		add(d)
	}
	for _, d := range []string{"facebook.com", "fbcdn.net", "web.telegram.org", "telegram.org", "t.me"} {
		add(d)
	}
	return out
}

type zapretState struct {
	Strategy string    `json:"strategy"`
	At       time.Time `json:"at"`
}

// zapretRunner держит один процесс winws2 и перебирает стратегии.
type zapretRunner struct {
	dir        string
	stateDir   string
	logger     *slog.Logger
	strategies []zapretStrategy
	probe      func(ctx context.Context, host string) error

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

// startZapret поднимает winws2 со стратегией, которая работала в прошлый раз
// (или первой), проверяет её и при неудаче за секунды переходит к следующей.
// Возвращает функцию остановки.
func startZapret(ctx context.Context, dir, stateDir string, groups map[string][]string, logger *slog.Logger) (func(), error) {
	exe := filepath.Join(dir, "bin", "winws2.exe")
	if _, err := os.Stat(exe); err != nil {
		return nil, fmt.Errorf("zapret: нет %s", exe)
	}
	if err := prepareZapretLists(dir, zapretExtraDomains(groups)); err != nil {
		return nil, fmt.Errorf("zapret: списки: %w", err)
	}
	strategies, err := loadZapretStrategies(dir)
	if err != nil {
		return nil, err
	}
	r := &zapretRunner{dir: dir, stateDir: stateDir, logger: logger, strategies: strategies, probe: probeTLS}
	ctx, cancel := context.WithCancel(ctx)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		r.run(ctx)
	}()
	return func() {
		cancel()
		<-loopDone
		r.stop()
	}, nil
}

func (r *zapretRunner) run(ctx context.Context) {
	start := r.savedIndex()
	idx, ok := r.pick(ctx, start)
	if ctx.Err() != nil {
		return
	}
	if !ok {
		r.logger.Warn("zapret: ни одна стратегия не прошла все проверки — оставлена лучшая", "стратегия", r.strategies[idx].Name)
	}
	failures := 0
	t := time.NewTicker(zapretRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.exited():
			r.logger.Warn("zapret: winws2 завершился — перезапуск", "стратегия", r.strategies[idx].Name)
			if !sleepCtx(ctx, time.Second) {
				return
			}
			r.launch(ctx, idx)
			continue
		}
		if r.score(ctx) == len(zapretProbeHosts) {
			failures = 0
			continue
		}
		failures++
		if failures < 2 {
			continue
		}
		failures = 0
		r.logger.Warn("zapret: стратегия перестала проходить — подбираем другую", "стратегия", r.strategies[idx].Name)
		idx, _ = r.pick(ctx, (idx+1)%len(r.strategies))
	}
}

// pick запускает стратегии по кругу начиная с from и возвращает первую, что
// прошла все проверки; если таких нет — лучшую по числу пройденных.
func (r *zapretRunner) pick(ctx context.Context, from int) (int, bool) {
	best, bestScore := from, -1
	for n := range r.strategies {
		i := (from + n) % len(r.strategies)
		if err := r.launch(ctx, i); err != nil {
			r.logger.Warn("zapret: winws2 не запустился", "стратегия", r.strategies[i].Name, "err", err)
			continue
		}
		if !sleepCtx(ctx, zapretWarmup) {
			return best, false
		}
		score := r.score(ctx)
		if ctx.Err() != nil {
			return best, false
		}
		r.logger.Info("zapret: проверка стратегии", "стратегия", r.strategies[i].Name, "прошло", score, "из", len(zapretProbeHosts))
		if score == len(zapretProbeHosts) {
			r.save(i)
			r.logger.Info("zapret: обход работает", "стратегия", r.strategies[i].Name)
			return i, true
		}
		if score > bestScore {
			best, bestScore = i, score
		}
	}
	if err := r.launch(ctx, best); err == nil {
		r.save(best)
	}
	return best, false
}

// score — сколько проверочных узлов ответили на TLS через текущую стратегию.
func (r *zapretRunner) score(ctx context.Context) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, host := range zapretProbeHosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			if r.probe(ctx, host) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
	return ok
}

func probeTLS(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, zapretProbeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return err
	}
	defer conn.Close()
	return tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx)
}

func (r *zapretRunner) launch(ctx context.Context, i int) error {
	r.stop()
	cmd := exec.CommandContext(ctx, filepath.Join(r.dir, "bin", "winws2.exe"), r.strategies[i].Args...)
	cmd.Dir = filepath.Join(r.dir, "bin")
	hideCommandWindow(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	r.mu.Lock()
	r.cmd, r.done = cmd, done
	r.mu.Unlock()
	return nil
}

func (r *zapretRunner) exited() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done == nil {
		return nil
	}
	return r.done
}

func (r *zapretRunner) stop() {
	r.mu.Lock()
	cmd, done := r.cmd, r.done
	r.cmd, r.done = nil, nil
	r.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func (r *zapretRunner) savedIndex() int {
	data, err := os.ReadFile(filepath.Join(r.stateDir, zapretStateFile))
	if err != nil {
		return 0
	}
	var st zapretState
	if json.Unmarshal(data, &st) != nil {
		return 0
	}
	for i, s := range r.strategies {
		if s.Name == st.Strategy {
			return i
		}
	}
	return 0
}

func (r *zapretRunner) save(i int) {
	data, err := json.Marshal(zapretState{Strategy: r.strategies[i].Name, At: time.Now().UTC()})
	if err != nil {
		return
	}
	_ = os.MkdirAll(r.stateDir, 0o755)
	_ = os.WriteFile(filepath.Join(r.stateDir, zapretStateFile), data, 0o644)
}
