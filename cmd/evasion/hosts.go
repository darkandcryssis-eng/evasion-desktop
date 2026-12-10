package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/dnsfix"
	"github.com/fitting-1c/evasion/internal/hosts"
	"github.com/fitting-1c/evasion/internal/sysmanifest"
)

// systemHostsPath — путь к системному hosts-файлу.
//
// На Windows этот путь — константа ОС (по размещению драйверов), и смысла
// делать его настраиваемым нет: правка не в этом файле не имеет никакого
// эффекта на системное разрешение имён. На не-Windows пакет пока не
// используется в живом движке, но путь определён для разработки/тестов (там
// это обычно `/etc/hosts`). Задание 3.1 называет Windows единственной целевой
// платформой, поэтому поведение на других ОС — развития ради, не продукта.
var systemHostsPath = func() string {
	if runtime.GOOS == "windows" {
		if sys := os.Getenv("SystemRoot"); sys != "" {
			return sys + `\System32\drivers\etc\hosts`
		}
		return `C:\Windows\System32\drivers\etc\hosts`
	}
	return "/etc/hosts"
}()

// hostsCommand — точка входа в подкоманду `evasion hosts`.
//
// Три подкоманды: status (посмотреть), apply (применить из конфига), clean
// (убрать всё управляемое движком). Специально нет «просто подать IP и имя
// руками» — поверхность управления контрактная и должна описываться конфигом,
// иначе hosts превратится в свалку.
func hostsCommand(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("укажите подкоманду: status | apply | clean\nСм. evasion hosts status -h")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		return hostsStatusCommand(ctx, rest)
	case "apply":
		return hostsApplyCommand(ctx, rest)
	case "clean":
		return hostsCleanCommand(ctx, rest)
	case "-h", "--help":
		fmt.Fprint(os.Stdout, hostsUsage)
		return nil
	default:
		return fmt.Errorf("неизвестная подкоманда %q\n\n%s", sub, hostsUsage)
	}
}

// hostsUsage собирается в рантайме, потому что `systemHostsPath` зависит от
// переменной окружения SystemRoot — константой её не сделать.
var hostsUsage = `evasion hosts — управление системным hosts-файлом (транспорт A)

  evasion hosts status            показать управляемые движком блоки
  evasion hosts apply --config F  применить transport_fallback из конфига
  evasion hosts clean             убрать все evasion-блоки из hosts

Правка hosts требует прав администратора; status — не требует.
Файл: ` + systemHostsPath + "\n"

// hostsBlockID — ID управляемого блока для transport_fallback (используется в
// Apply и Clean). Хранится константой: при переименовании его маркер в hosts
// у существующих пользователей не узнается, и Clean пропустит старый блок.
// Если когда-то понадобится переименование, Clean обязан принимать оба имени
// — старое и новое — до окончания переходного периода.
const hostsBlockID = "cloudflare-fallback"

// hostsStatusInfo — машинно-читаемый вывод status.
type hostsStatusInfo struct {
	Path         string          `json:"path"`
	Exists       bool            `json:"exists"`
	Readable     bool            `json:"readable"`
	BlockPresent bool            `json:"block_present"`
	Block        *hostsBlockInfo `json:"block,omitempty"`
}

// hostsBlockInfo — что лежит в блоке, кратко.
type hostsBlockInfo struct {
	ID      string   `json:"id"`
	Entries []string `json:"entries"`
}

// hostsStatusCommand показывает состояние hosts: есть ли управляемый блок, что
// в нём. Не требует прав — только чтение.
func hostsStatusCommand(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("hosts status", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	if err := fs.Parse(args); err != nil {
		return err
	}

	info := hostsStatusInfo{Path: systemHostsPath}
	data, err := os.ReadFile(systemHostsPath)
	switch {
	case os.IsNotExist(err):
		info.Exists = false
	case err != nil:
		info.Exists = true
		info.Readable = false
	default:
		info.Exists = true
		info.Readable = true
		h := hosts.Parse(data)
		if h.HasBlock(hostsBlockID) {
			info.BlockPresent = true
			info.Block = &hostsBlockInfo{
				ID:      hostsBlockID,
				Entries: extractBlockEntries(data, hostsBlockID),
			}
		}
	}

	if *jsonOut {
		return writeJSON(os.Stdout, info)
	}
	printHostsStatus(os.Stdout, info)
	return nil
}

// extractBlockEntries вытаскивает строки «IP host» из управляемого блока.
// Отдельно от internal/hosts, потому что hosts.Hosts хранит строки блока без
// семантики; тут только для вывода, не для правки.
func extractBlockEntries(data []byte, id string) []string {
	begin := "# >>> evasion:" + id + " begin >>>"
	end := "# <<< evasion:" + id + " end <<<"
	in := false
	var entries []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == begin {
			in = true
			continue
		}
		if line == end {
			in = false
			continue
		}
		if in && line != "" && !strings.HasPrefix(line, "#") {
			entries = append(entries, line)
		}
	}
	return entries
}

func printHostsStatus(w *os.File, info hostsStatusInfo) {
	fmt.Fprintf(w, "hosts: %s\n", info.Path)
	switch {
	case !info.Exists:
		fmt.Fprintln(w, "состояние: файл не найден")
	case !info.Readable:
		fmt.Fprintln(w, "состояние: не читается (нужны права?)")
	case !info.BlockPresent:
		fmt.Fprintln(w, "управляемый блок: отсутствует (hosts нетронут)")
	default:
		fmt.Fprintf(w, "управляемый блок: evasion:%s, записей: %d\n", info.Block.ID, len(info.Block.Entries))
		for _, e := range info.Block.Entries {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
}

// hostsApplyCommand читает конфиг, собирает блок из TransportFallback и
// применяет в hosts.
func hostsApplyCommand(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("hosts apply", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "путь к файлу конфигурации (обязательно)")
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("укажите --config: без него нечего применять")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if !cfg.TransportFallback.Enabled {
		return fmt.Errorf("в конфиге transport_fallback.enabled=false: нечего применять")
	}

	if elev, checked := elevated(); checked && !elev {
		return fmt.Errorf("правка hosts требует прав администратора")
	}

	changed, err := applyFallback(cfg.TransportFallback)
	if err != nil {
		return err
	}
	// Запись в журнал системных изменений — чтобы evasion cleanup знал,
	// что откатывать. Пишем всегда (включая changed=false): прежний блок
	// в hosts мог появиться от предыдущего запуска, и его тоже надо
	// учитывать для cleanup. Ошибку записи не роняем в фатал: применение
	// уже успешно, журнал — побочная наблюдаемость.
	allDomains := transportFallbackDomains(cfg.TransportFallback)
	if err := recordHostsBlockApplied(hostsBlockID, allDomains); err != nil {
		fmt.Fprintf(os.Stderr, "ВНИМАНИЕ: не удалось записать в журнал системных изменений: %v\n", err)
	}

	// Выходим с чистым статусом, но помечаем в JSON, что меняли или нет.
	if *jsonOut {
		return writeJSON(os.Stdout, struct {
			Changed bool                            `json:"changed"`
			Entries []config.TransportFallbackEntry `json:"entries"`
		}{changed, cfg.TransportFallback.Entries})
	}
	if changed {
		fmt.Printf("применено: %d доменов, %d групп IP\n",
			len(allDomains), len(cfg.TransportFallback.Entries))
		for _, e := range cfg.TransportFallback.Entries {
			fmt.Printf("  %s → %s\n", strings.Join(e.Domains, ", "), e.SafeIP)
		}
	} else {
		fmt.Println("без изменений: блок уже совпадает")
	}
	fmt.Println("не забудь: ipconfig /flushdns")
	return nil
}

// applyFallback — чистая часть apply: читает текущий hosts, собирает блок,
// пишет при изменении. Выделено отдельно, чтобы на синтетике проверять без
// обращения к системному hosts. internal/hosts уже чистый; эта функция — её
// обёртка для доменной логики (сборка записей из конфига) + I/O.
//
// Собирает ВСЕ Entries в один управляемый блок (единый ID = hostsBlockID).
// Разные entries кладут в блок разные записи (IP, Host) — hosts.ManagedBlock
// не навязывает единый IP на блок, он просто рендерит список Entry строками.
// Поэтому мультисетевой transport_fallback (gateway/media на одном IP, cdn
// на другом) выражается без ветвления по ID блока.
func applyFallback(f config.TransportFallback) (changed bool, err error) {
	data, err := os.ReadFile(systemHostsPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, &hostsUnavailableError{fmt.Errorf("чтение hosts: %w", err)}
		}
		data = nil // пустой hosts — создадим с нуля
	}
	h := hosts.Parse(data)
	if len(f.Entries) == 0 {
		if !h.Remove(hostsBlockID) {
			return false, nil
		}
		if err := writeHostsInPlace(systemHostsPath, h.Render(), data); err != nil {
			return false, err
		}
		return true, nil
	}

	// Собираем все (IP, Host) пары из всех Entries по порядку.
	// Entries уже заполнены парсером: либо из нового формата entries, либо
	// свёрнуты из старого safe_ip+domains в одну Entry.
	var entries []hosts.Entry
	for _, e := range f.Entries {
		candidates := e.Candidates()
		if len(candidates) == 0 {
			continue
		}
		for _, d := range e.Domains {
			entries = append(entries, hosts.Entry{IP: candidates[0], Host: d})
		}
	}

	block := hosts.ManagedBlock{
		ID: hostsBlockID,
		Comment: []string{
			"Transport-A: подмена доменов на незаблокированные Cloudflare IP.",
			"Нужна, пока ISP режет SYN до реального диапазона Discord (162.159.*)",
			"на TCP:443. Разные Cloudflare Spectrum endpoints не серверят чужой",
			"SNI, поэтому разные домены разводятся на разные IP (суффикс .232",
			"для gateway/media, .233 для cdn.discordapp.com).",
			"Управляется evasion hosts apply/clean.",
		},
		Entries: entries,
	}

	changed, err = h.Apply(block)
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}

	out := h.Render()
	if err := writeHostsInPlace(systemHostsPath, out, data); err != nil {
		return false, err
	}
	return true, nil
}

// transportFallbackDomains возвращает плоский список всех доменов из всех
// Entries — для логирования и записи в sysmanifest, где важен список доменов
// независимо от того, как они разбиты по IP.
func transportFallbackDomains(f config.TransportFallback) []string {
	var out []string
	for _, e := range f.Entries {
		out = append(out, e.Domains...)
	}
	return out
}

type hostsUnavailableError struct{ error }

func (err *hostsUnavailableError) Unwrap() error { return err.error }

// writeHostsInPlace перезаписывает hosts без замены файла: ACL системного
// каталога Windows могут запрещать move-replace даже администратору.
func writeHostsInPlace(path string, data, original []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return &hostsUnavailableError{fmt.Errorf("открытие hosts для записи: %w", err)}
	}
	defer f.Close()
	return replaceHostsContents(f, data, original)
}

type hostsWriteFile interface {
	WriteAt([]byte, int64) (int, error)
	Truncate(int64) error
	Sync() error
}

func replaceHostsContents(f hostsWriteFile, data, original []byte) error {
	mayHaveChanged, err := writeHostsContents(f, data)
	if err == nil {
		return nil
	}
	if !mayHaveChanged && (errors.Is(err, os.ErrPermission) || isHostsLockError(err)) {
		return &hostsUnavailableError{err}
	}
	if _, restoreErr := writeHostsContents(f, original); restoreErr != nil {
		return fmt.Errorf("%w; не удалось восстановить hosts: %w", err, restoreErr)
	}
	return &hostsUnavailableError{fmt.Errorf("%w (исходное содержимое hosts восстановлено)", err)}
}

func writeHostsContents(f hostsWriteFile, data []byte) (mayHaveChanged bool, err error) {
	if n, err := f.WriteAt(data, 0); err != nil {
		return n > 0, fmt.Errorf("запись hosts: %w", err)
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		return true, fmt.Errorf("обрезка hosts: %w", err)
	}
	if err := f.Sync(); err != nil {
		// Sync обязателен: без него система может откладывать запись, и при
		// падении питания hosts останется в прежнем виде. Для системного
		// файла это нежелательно.
		return true, fmt.Errorf("sync hosts: %w", err)
	}
	return true, nil
}

// hostsCleanCommand удаляет управляемый блок из hosts.
//
// Не требует конфига: ID блока известен константой. Это осознано — Clean
// должен работать даже когда конфиг потерян, иначе невозможно откатить
// изменение, если юзер удалил cfg.json.
func hostsCleanCommand(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("hosts clean", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if elev, checked := elevated(); checked && !elev {
		return fmt.Errorf("правка hosts требует прав администратора")
	}

	data, err := os.ReadFile(systemHostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			if *jsonOut {
				return writeJSON(os.Stdout, map[string]bool{"removed": false, "exists": false})
			}
			fmt.Println("hosts не найден — нечего убирать")
			return nil
		}
		return fmt.Errorf("чтение hosts: %w", err)
	}

	h := hosts.Parse(data)
	removed := h.Remove(hostsBlockID)
	if !removed {
		// Из журнала — тоже убираем на случай, если запись осталась от
		// предыдущего запуска, а блок в hosts уже удалён руками.
		_ = removeHostsBlockRecord(hostsBlockID)
		if *jsonOut {
			return writeJSON(os.Stdout, map[string]bool{"removed": false})
		}
		fmt.Println("без изменений: управляемого блока не было")
		return nil
	}

	if err := writeHostsInPlace(systemHostsPath, h.Render(), data); err != nil {
		return err
	}
	// Отменили — вычёркиваем из журнала (cleanup потом не будет пытаться
	// отменить то, чего уже нет).
	_ = removeHostsBlockRecord(hostsBlockID)
	if *jsonOut {
		return writeJSON(os.Stdout, map[string]bool{"removed": true})
	}
	fmt.Println("удалено: evasion:" + hostsBlockID)
	fmt.Println("не забудь: ipconfig /flushdns")
	return nil
}

// recordHostsBlockApplied сохраняет в sysmanifest, что блок id с данными
// домены был применён. Используется и ручной hosts apply, и автоприменением
// при старте.
func recordHostsBlockApplied(id string, domains []string) error {
	path := filepath.Join(defaultStateDir, "system.json")
	m, err := sysmanifest.Open(path)
	if err != nil {
		return err
	}
	undo := struct {
		BlockID string   `json:"block_id"`
		Domains []string `json:"domains"`
	}{BlockID: id, Domains: domains}
	return m.Record(sysmanifest.KindHostsEntry, "hosts-block:"+id, undo)
}

// removeHostsBlockRecord вычёркивает запись блока из sysmanifest. Безопасно
// вызывать на несуществующей записи.
func removeHostsBlockRecord(id string) error {
	path := filepath.Join(defaultStateDir, "system.json")
	m, err := sysmanifest.Open(path)
	if err != nil {
		return err
	}
	return m.Remove(sysmanifest.KindHostsEntry, "hosts-block:"+id)
}

const (
	transportFallbackProbeTimeout  = 3 * time.Second
	transportFallbackCheckInterval = 10 * time.Minute
	// transportFallbackFirstCheck — первая перепроверка после включения:
	// стартовая проверка идёт до десинка и при DPI не проходит, а через
	// полминуты обход уже работает и проверка видит настоящие рабочие адреса.
	transportFallbackFirstCheck = 15 * time.Second
	// transportFallbackConfirmCheck — повторная проверка, без согласия которой
	// адрес в hosts не меняется.
	transportFallbackConfirmCheck = 2 * time.Minute
	// transportFallbackNudgeGap — внеплановые проверки по срыву соединений не
	// чаще этого: срыв обычно идёт пачкой ClientHello.
	transportFallbackNudgeGap = 45 * time.Second
)

type fallbackCandidateProbe func(context.Context, string, string) error

func probeTransportFallbackCandidate(ctx context.Context, ip, serverName string) error {
	probeCtx, cancel := context.WithTimeout(ctx, transportFallbackProbeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	return tlsConn.HandshakeContext(probeCtx)
}

func selectHealthyTransportFallback(ctx context.Context, f config.TransportFallback, probe fallbackCandidateProbe) (config.TransportFallback, []config.TransportFallbackEntry) {
	return selectHealthyTransportFallbackFrom(ctx, f, probe, nil, nil)
}

// fallbackIPsByDomain — нынешний адрес каждой группы по её первому домену.
func fallbackIPsByDomain(f config.TransportFallback) map[string]string {
	out := map[string]string{}
	for _, e := range f.Entries {
		if len(e.Domains) > 0 {
			out[e.Domains[0]] = e.SafeIP
		}
	}
	return out
}

// selectHealthyTransportFallbackFrom выбирает адрес каждой группы. prefer —
// адреса, которые уже стоят в hosts: рабочий нынешний адрес не меняется, даже
// если ожил кандидат выше по списку, а без единого прошедшего кандидата
// остаётся нынешний — иначе «смена» увела бы с рабочего адреса на такой же
// непроверенный (проверка сама идёт через DPI и может не пройти).
// directAddr — настоящий адрес домена в обход hosts (через DoH). Нужен, когда
// ни один запасной адрес не отвечает: тогда домен лучше оставить обычному DNS.
type directAddr func(context.Context, string) (string, error)

func selectHealthyTransportFallbackFrom(ctx context.Context, f config.TransportFallback, probe fallbackCandidateProbe, prefer map[string]string, direct directAddr) (config.TransportFallback, []config.TransportFallbackEntry) {
	if probe == nil {
		probe = probeTransportFallbackCandidate
	}
	selected := f
	selected.Entries = make([]config.TransportFallbackEntry, len(f.Entries))
	ok := make([]bool, len(f.Entries))
	// Все группы и все кандидаты проверяются одновременно: проверка идёт до
	// запуска десинка, и при DPI каждая ждёт таймаут. По очереди это
	// складывалось в секунды задержки включения на каждую группу.
	var wg sync.WaitGroup
	for n, entry := range f.Entries {
		candidates := entry.Candidates()
		if len(candidates) == 0 || len(entry.Domains) == 0 {
			continue
		}
		wg.Add(1)
		go func(n int, entry config.TransportFallbackEntry, candidates []string) {
			defer wg.Done()
			results := make([]error, len(candidates))
			var inner sync.WaitGroup
			for i, candidate := range candidates {
				inner.Add(1)
				go func(index int, ip string) {
					defer inner.Done()
					results[index] = probe(ctx, ip, entry.Domains[0])
				}(i, candidate)
			}
			inner.Wait()
			// Проверка до запуска десинка может не пройти из-за самого DPI,
			// поэтому без рабочего кандидата оставляем нынешний адрес, а при
			// первом включении — первый.
			chosen := candidates[0]
			current := slices.Index(candidates, prefer[entry.Domains[0]])
			if current >= 0 {
				chosen = candidates[current]
			}
			if current >= 0 && results[current] == nil {
				ok[n] = true
			} else {
				for i, err := range results {
					if err == nil {
						chosen, ok[n] = candidates[i], true
						break
					}
				}
			}
			// Ни один запасной адрес не ответил, а настоящий (через обычное
			// разрешение имени) отвечает — закреплять домен в hosts за мёртвым
			// адресом хуже, чем не трогать его.
			if !ok[n] && direct != nil {
				if ip, err := direct(ctx, entry.Domains[0]); err == nil && probe(ctx, ip, entry.Domains[0]) == nil {
					chosen, ok[n] = "", true
				}
			}
			selected.Entries[n] = config.TransportFallbackEntry{SafeIP: chosen, Domains: entry.Domains}
		}(n, entry, candidates)
	}
	wg.Wait()
	var unavailable []config.TransportFallbackEntry
	kept := selected.Entries[:0]
	for n, entry := range f.Entries {
		if !ok[n] {
			unavailable = append(unavailable, entry)
		}
		if selected.Entries[n].SafeIP != "" {
			kept = append(kept, selected.Entries[n])
		}
	}
	selected.Entries = kept
	return selected, unavailable
}

// transportFallbackWarned — группы из последнего предупреждения. Перепроверка
// с тем же итогом не повторяет его: иначе журнал забивался одними и теми же
// строками каждые несколько секунд.
var transportFallbackWarned atomic.Pointer[string]

func warnUnavailableTransportFallback(entries []config.TransportFallbackEntry, logger *slog.Logger) {
	var key strings.Builder
	for _, entry := range entries {
		key.WriteString(strings.Join(entry.Domains, ","))
		key.WriteByte(';')
	}
	k := key.String()
	if last := transportFallbackWarned.Swap(&k); last != nil && *last == k {
		return
	}
	for _, entry := range entries {
		logger.Warn("transport_fallback: ни один кандидат не прошёл TCP/TLS-проверку, оставлен первый адрес",
			"домены", entry.Domains)
	}
}

func sameTransportFallbackSelection(a, b config.TransportFallback) bool {
	if len(a.Entries) != len(b.Entries) {
		return false
	}
	for i := range a.Entries {
		if a.Entries[i].SafeIP != b.Entries[i].SafeIP || len(a.Entries[i].Domains) != len(b.Entries[i].Domains) {
			return false
		}
		for j := range a.Entries[i].Domains {
			if a.Entries[i].Domains[j] != b.Entries[i].Domains[j] {
				return false
			}
		}
	}
	return true
}

func startTransportFallback(ctx context.Context, f config.TransportFallback, logger *slog.Logger, probe fallbackCandidateProbe, checkElevation func() (bool, bool)) (func(), error) {
	if elev, checked := checkElevation(); checked && !elev {
		return nil, fmt.Errorf("transport_fallback включён, но нет прав администратора — hosts править нельзя")
	}
	selected, unavailable := selectHealthyTransportFallback(ctx, f, probe)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Домены, которые прошлый сеанс оставил обычному DNS (все запасные адреса
	// молчали, настоящий отвечал), сразу не закрепляем: иначе после каждого
	// запуска сервис стоял бы, пока монитор не снимет их заново.
	if direct := loadTransportDirect(time.Now()); len(direct) > 0 {
		var skipped []string
		selected.Entries, skipped = withoutDirect(selected.Entries, direct)
		var still []config.TransportFallbackEntry
		for _, e := range unavailable {
			if !direct[e.Domains[0]] {
				still = append(still, e)
			}
		}
		unavailable = still
		if len(skipped) > 0 {
			logger.Info("transport_fallback: домены оставлены обычному DNS — запасные адреса не отвечали в прошлый раз", "домены", skipped)
		}
	}
	warnUnavailableTransportFallback(unavailable, logger)
	changed, err := applyFallback(selected)
	if err == nil && !changed {
		err = checkHostsWritable()
	}
	if err != nil {
		var unavailableErr *hostsUnavailableError
		if errors.As(err, &unavailableErr) {
			logger.Warn("Файл hosts закрыт для записи, обход работает без запасных адресов", "ошибка", err)
			return nil, nil
		}
		return nil, fmt.Errorf("transport_fallback: %w", err)
	}
	// Пишем в журнал системных изменений — одинаково для changed=true/false.
	// Если блок там уже есть (прошлый запуск), Record его замещает с новым
	// временем применения.
	allDomains := transportFallbackDomains(selected)
	if err := recordHostsBlockApplied(hostsBlockID, allDomains); err != nil {
		logger.Info("transport_fallback: не удалось записать в журнал системных изменений",
			"ошибка", err)
	}
	if changed {
		logger.Info("transport_fallback: применён блок",
			"id", hostsBlockID, "групп_IP", len(selected.Entries), "доменов", len(allDomains))
	} else {
		logger.Info("transport_fallback: блок уже в hosts, пропуск",
			"id", hostsBlockID, "групп_IP", len(selected.Entries), "доменов", len(allDomains))
	}
	return startTransportFallbackMonitor(ctx, f, selected, logger, probe), nil
}

func checkHostsWritable() error {
	f, err := os.OpenFile(systemHostsPath, os.O_WRONLY, 0)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return &hostsUnavailableError{fmt.Errorf("открытие hosts для записи: %w", err)}
	}
	return f.Close()
}

// transportFallbackNudge — внеплановая перепроверка: движок зовёт её, когда
// соединения к домену из запасных адресов срываются (ротация стратегии).
var transportFallbackNudge atomic.Pointer[func(sni string)]

func nudgeTransportFallback(sni string) {
	if f := transportFallbackNudge.Load(); f != nil {
		(*f)(sni)
	}
}

// fallbackCovers — домен входит в запасные адреса (сам или поддомен).
func fallbackCovers(domains []string, sni string) bool {
	sni = strings.ToLower(strings.TrimSuffix(sni, "."))
	for _, d := range domains {
		d = strings.ToLower(d)
		if sni == d || strings.HasSuffix(sni, "."+d) {
			return true
		}
	}
	return false
}

func startTransportFallbackMonitor(ctx context.Context, f, current config.TransportFallback, logger *slog.Logger, probe fallbackCandidateProbe) func() {
	monitorCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	nudges := make(chan string, 1)
	domains := transportFallbackDomains(f)
	nudge := func(sni string) {
		if !fallbackCovers(domains, sni) {
			return
		}
		select {
		case nudges <- sni:
		default:
		}
	}
	transportFallbackNudge.Store(&nudge)
	go func() {
		defer close(done)
		timer := time.NewTimer(transportFallbackFirstCheck)
		defer timer.Stop()
		checks := 0
		// pending — выбор, который увидела прошлая проверка. Адрес в hosts
		// меняется, только если две проверки подряд согласны: одиночная неудача
		// (проверка идёт через тот же десинк) не должна перекидывать приложения,
		// уже подключённые к рабочему адресу. Подтверждение — через
		// transportFallbackConfirmCheck, а не через обычные 10 минут: пока оно
		// ждёт, сервис на сломанном адресе стоит.
		var pending *config.TransportFallback
		var lastCheck time.Time
		check := func() {
			lastCheck = time.Now()
			next, unavailable := selectHealthyTransportFallbackFrom(monitorCtx, f, probe, fallbackIPsByDomain(current), resolveDirectAddr)
			if monitorCtx.Err() != nil {
				return
			}
			warnUnavailableTransportFallback(unavailable, logger)
			rememberTransportDirect(f, next, unavailable, time.Now())
			if sameTransportFallbackSelection(current, next) {
				pending = nil
				return
			}
			// Снять домен с мёртвого адреса можно сразу: настоящий адрес только
			// что ответил, а ждать подтверждения — значит держать сервис лежащим.
			unpinOnly := onlyUnpins(current, next)
			if !unpinOnly && (pending == nil || !sameTransportFallbackSelection(*pending, next)) {
				pending = &next
				timer.Reset(transportFallbackConfirmCheck)
				logger.Info("transport_fallback: проверка предлагает другой адрес, ждём подтверждения", "смена", transportFallbackDiff(current, next), "через", transportFallbackConfirmCheck.String())
				return
			}
			pending = nil
			changed, err := applyFallback(next)
			if err != nil {
				logger.Warn("transport_fallback: не удалось обновить hosts-блок", "ошибка", err)
				return
			}
			if err := recordHostsBlockApplied(hostsBlockID, transportFallbackDomains(next)); err != nil {
				logger.Warn("transport_fallback: не удалось обновить журнал системных изменений", "ошибка", err)
			}
			if changed {
				flushDNSCache() // приложения сразу получат новые адреса
			}
			if unpinOnly {
				logger.Info("transport_fallback: запасные адреса не отвечают, настоящие отвечают — домены сняты с hosts",
					"групп_снято", len(current.Entries)-len(next.Entries))
			}
			logger.Info("transport_fallback: кандидаты перепроверены",
				"изменён", changed,
				"смена", transportFallbackDiff(current, next),
				"групп_IP", len(next.Entries),
				"доменов", len(transportFallbackDomains(next)))
			current = next
		}
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-timer.C:
				checks++
				timer.Reset(transportFallbackNextCheck(checks))
				check()
			case sni := <-nudges:
				if time.Since(lastCheck) < transportFallbackNudgeGap {
					continue
				}
				logger.Info("transport_fallback: соединения срываются — внеплановая проверка адресов", "sni", sni)
				check()
			}
		}
	}()
	return func() {
		transportFallbackNudge.CompareAndSwap(&nudge, nil)
		cancel()
		<-done
	}
}

// transportFallbackNextCheck — когда следующая перепроверка: вскоре после первой
// (подтвердить или отменить её вывод), дальше раз в transportFallbackCheckInterval.
func transportFallbackNextCheck(done int) time.Duration {
	if done == 1 {
		return transportFallbackConfirmCheck
	}
	return transportFallbackCheckInterval
}

// transportFallbackDiff — «первый домен группы: старый адрес → новый» для журнала.
func transportFallbackDiff(a, b config.TransportFallback) string {
	old := map[string]string{}
	for _, e := range a.Entries {
		if len(e.Domains) > 0 {
			old[e.Domains[0]] = e.SafeIP
		}
	}
	var parts []string
	for _, e := range b.Entries {
		if len(e.Domains) == 0 {
			continue
		}
		if prev := old[e.Domains[0]]; prev != e.SafeIP {
			parts = append(parts, e.Domains[0]+": "+prev+" → "+e.SafeIP)
		}
	}
	return strings.Join(parts, "; ")
}

// resolveDirectAddr — первый IPv4-адрес домена через DoH: hosts-блок Evasion
// и подмена ответов провайдером на него не влияют.
func resolveDirectAddr(ctx context.Context, domain string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := directResolver.Resolve(ctx, domain)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if a.Is4() {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("нет IPv4-адреса для %s", domain)
}

var directResolver = dnsfix.NewResolver()

// transportDirectFile — домены, оставленные обычному DNS, с временем решения.
const (
	transportDirectFile = "transport-direct.json"
	transportDirectTTL  = 24 * time.Hour
)

func loadTransportDirect(now time.Time) map[string]bool {
	data, err := os.ReadFile(filepath.Join(defaultStateDir, transportDirectFile))
	if err != nil {
		return nil
	}
	var stored map[string]time.Time
	if json.Unmarshal(data, &stored) != nil {
		return nil
	}
	out := map[string]bool{}
	for d, at := range stored {
		if now.Sub(at) < transportDirectTTL {
			out[d] = true
		}
	}
	return out
}

// rememberTransportDirect записывает, какие группы сейчас оставлены обычному
// DNS (их нет в выборе, хотя кандидаты есть, и они не в списке недоступных).
func rememberTransportDirect(all, chosen config.TransportFallback, unavailable []config.TransportFallbackEntry, now time.Time) {
	pinned := map[string]bool{}
	for _, e := range chosen.Entries {
		if len(e.Domains) > 0 {
			pinned[e.Domains[0]] = true
		}
	}
	down := map[string]bool{}
	for _, e := range unavailable {
		if len(e.Domains) > 0 {
			down[e.Domains[0]] = true
		}
	}
	path := filepath.Join(defaultStateDir, transportDirectFile)
	stored := map[string]time.Time{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &stored)
	}
	changed := false
	for _, e := range all.Entries {
		if len(e.Domains) == 0 || len(e.Candidates()) == 0 {
			continue
		}
		d := e.Domains[0]
		_, had := stored[d]
		switch {
		case !pinned[d] && !down[d]:
			stored[d] = now
			changed = changed || !had
		case had:
			delete(stored, d)
			changed = true
		}
	}
	if !changed {
		return
	}
	if data, err := json.Marshal(stored); err == nil {
		_ = os.MkdirAll(defaultStateDir, 0o755)
		_ = os.WriteFile(path, data, 0o644)
	}
}

// withoutDirect убирает группы, оставленные обычному DNS.
func withoutDirect(entries []config.TransportFallbackEntry, direct map[string]bool) ([]config.TransportFallbackEntry, []string) {
	var kept []config.TransportFallbackEntry
	var skipped []string
	for _, e := range entries {
		if len(e.Domains) > 0 && direct[e.Domains[0]] {
			skipped = append(skipped, e.Domains[0])
			continue
		}
		kept = append(kept, e)
	}
	return kept, skipped
}

// onlyUnpins — next отличается от current только снятыми группами: адреса
// оставшихся групп те же.
func onlyUnpins(current, next config.TransportFallback) bool {
	if len(next.Entries) >= len(current.Entries) {
		return false
	}
	cur := fallbackIPsByDomain(current)
	for _, e := range next.Entries {
		if len(e.Domains) == 0 || cur[e.Domains[0]] != e.SafeIP {
			return false
		}
	}
	return true
}
