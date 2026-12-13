package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
	wr "github.com/wailsapp/wails/v2/pkg/runtime"
)

var appBuild string

type reportStep struct {
	Stage      string `json:"stage"`
	Status     string `json:"status"`
	Code       string `json:"code"`
	MS         int64  `json:"ms"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}
type reportService struct {
	Service         string       `json:"service"`
	Status          string       `json:"status"`
	CheckedAt       string       `json:"checkedAt"`
	Route           string       `json:"route,omitempty"`
	ConfiguredRoute string       `json:"configuredRoute,omitempty"`
	Steps           []reportStep `json:"steps"`
}
type reportRoute struct {
	DC        int    `json:"dc"`
	Media     bool   `json:"media"`
	IPv6      bool   `json:"ipv6,omitempty"`
	DownBPS   int64  `json:"downBps,omitempty"`
	Code      string `json:"code"`
	Transport string `json:"transport"`
	Status    string `json:"status"`
	CheckedAt string `json:"checkedAt"`
	LatencyMS int64  `json:"latencyMs"`
	Failures  int    `json:"failures"`
	Stability int    `json:"stability,omitempty"`
	Drops     int    `json:"drops,omitempty"`
}
type reportDisconnect struct {
	At              string `json:"at"`
	Transport       string `json:"transport"`
	DC              int    `json:"dc"`
	Media           bool   `json:"media"`
	Stage           string `json:"stage"`
	Cause           string `json:"cause"`
	DurationMS      int64  `json:"durationMs"`
	BytesDown       uint64 `json:"bytesDown"`
	Recovered       bool   `json:"recovered"`
	RecoveryFailure string `json:"recoveryFailure,omitempty"`
}
type reportTraffic struct {
	Running     bool               `json:"running"`
	Active      int64              `json:"active"`
	Connections uint64             `json:"connections"`
	BytesUp     uint64             `json:"bytesUp"`
	BytesDown   uint64             `json:"bytesDown"`
	Failures    uint64             `json:"failures"`
	Switches    uint64             `json:"switches,omitempty"`
	Rejected    uint64             `json:"rejected"`
	Speeds      []SpeedSample      `json:"speeds"`
	Disconnects []reportDisconnect `json:"disconnects,omitempty"`
}
type reportEngine struct {
	Voice       string `json:"voice"`
	Quic        string `json:"quic"`
	Boost       bool   `json:"boost"`
	Restarts    int    `json:"restarts"`
	Complete    int64  `json:"helloComplete"`
	Assembled   int64  `json:"helloAssembled"`
	Skipped     int64  `json:"helloSkipped"`
	Retransmits int64  `json:"helloRetransmits"`
}
type reportTelegramCalls struct {
	LastChange    string `json:"lastChange"`
	STUN          int64  `json:"stun"`
	DTLS          int64  `json:"dtls"`
	Legacy        int64  `json:"legacy"`
	DirectReplies int64  `json:"directReplies"`
	RelayOpening  bool   `json:"relayOpening"`
	RelayActive   bool   `json:"relayActive"`
	RelayAttempts int64  `json:"relayAttempts"`
	RelayFailures int64  `json:"relayFailures"`
	RelayTX       int64  `json:"relayTx"`
	RelayRX       int64  `json:"relayRx"`
}

func readCallDiagnostics(at string, rec map[string]any) *reportTelegramCalls {
	opening, _ := rec["relayOpening"].(bool)
	active, _ := rec["relayActive"].(bool)
	return &reportTelegramCalls{
		LastChange: reportTime(at),
		STUN:       max(0, num(rec["stun"])), DTLS: max(0, num(rec["dtls"])), Legacy: max(0, num(rec["legacy"])),
		DirectReplies: max(0, num(rec["directReplies"])), RelayOpening: opening, RelayActive: active,
		RelayAttempts: max(0, num(rec["relayAttempts"])), RelayFailures: max(0, num(rec["relayFailures"])),
		RelayTX: max(0, num(rec["relayTx"])), RelayRX: max(0, num(rec["relayRx"])),
	}
}

type reportConflicts struct {
	Stopped []string `json:"stopped"`
	Failed  []string `json:"failed"`
}
type reportDiscordProxy struct {
	At    string                   `json:"at"`
	Hosts []reportDiscordProxyHost `json:"hosts"`
}

type reportDiscordProxyHost struct {
	Host        string `json:"host"`
	Connections int64  `json:"connections"`
	Replied     int64  `json:"replied"`
	Unreplied   int64  `json:"unreplied"`
}

func readDiscordProxyStats(at string, raw any) *reportDiscordProxy {
	stats := &reportDiscordProxy{At: reportTime(at)}
	rows, _ := raw.([]any)
	for _, host := range []string{"discord.com", "gateway.discord.gg"} {
		for _, row := range rows {
			values, _ := row.(map[string]any)
			if name, _ := values["host"].(string); name != host {
				continue
			}
			connections := max(0, num(values["connections"]))
			replied := min(connections, max(0, num(values["replied"])))
			unreplied := min(connections-replied, max(0, num(values["unreplied"])))
			stats.Hosts = append(stats.Hosts, reportDiscordProxyHost{host, connections, replied, unreplied})
			break
		}
	}
	if len(stats.Hosts) == 0 {
		return nil
	}
	return stats
}

type safeReport struct {
	Version         string               `json:"version,omitempty"`
	Build           string               `json:"build,omitempty"`
	Elevated        bool                 `json:"elevated"`
	PreviousUnclean bool                 `json:"previousUnclean"`
	Engine          *reportEngine        `json:"engine,omitempty"`
	Conflicts       *reportConflicts     `json:"conflicts,omitempty"`
	YouTube         *YouTubeHealthView   `json:"youtube,omitempty"`
	MetaReserve     *reportMetaReserve   `json:"metaReserve,omitempty"`
	Games           *reportGames         `json:"games,omitempty"`
	Driver          *reportDriver        `json:"driver,omitempty"`
	Schema          int                  `json:"schema"`
	GeneratedAt     string               `json:"generatedAt"`
	Platform        string               `json:"platform"`
	EnginePhase     string               `json:"enginePhase"`
	Services        []reportService      `json:"services"`
	Routes          []reportRoute        `json:"routes"`
	Telegram        reportTraffic        `json:"telegram"`
	TelegramCalls   *reportTelegramCalls `json:"telegramCalls,omitempty"`
	DiscordProxy    *reportDiscordProxy  `json:"discordProxy,omitempty"`
	DiscordTCP      []string             `json:"discordTcp,omitempty"`
}

type reportMetaReserve struct {
	State     string `json:"state"`
	Stalls    int    `json:"stalls"`
	Threshold int    `json:"threshold"`
	WindowSec int    `json:"windowSec"`
	Reason    string `json:"reason,omitempty"`
	RetryAt   string `json:"retryAt,omitempty"`
}

func readMetaReserveReport(dir string, pid int) *reportMetaReserve {
	if pid <= 0 {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "state", "meta-reserve.json"))
	if err != nil || len(b) > 2048 {
		return nil
	}
	var raw struct {
		reportMetaReserve
		PID int `json:"pid"`
	}
	if json.Unmarshal(b, &raw) != nil || raw.PID != pid {
		return nil
	}
	s := raw.reportMetaReserve
	s.State = allowed(s.State, "waiting_threshold", "starting", "foreign_proxy", "tunnel_failed", "active", "foreign_tun", "disabled", "listen_failed")
	if s.State == "unknown" {
		return nil
	}
	s.Threshold = min(max(0, s.Threshold), 100)
	s.Stalls = min(max(0, s.Stalls), s.Threshold)
	s.WindowSec = min(max(0, s.WindowSec), 3600)
	s.Reason, s.RetryAt = allowed(s.Reason, "", "timeout", "registration_timeout", "registration_error", "tunnel_open_error"), reportTime(s.RetryAt)
	if s.Reason == "unknown" || s.State != "tunnel_failed" {
		s.Reason = ""
	}
	if s.State != "tunnel_failed" {
		s.RetryAt = ""
	}
	return &s
}

func reportDiscordTCP(lines []LogLine) []string {
	var out []string
	for _, line := range lines {
		if line.Msg != "Discord TCP: диагностический снимок" || strings.TrimSpace(line.Attrs) == "" {
			continue
		}
		out = append(out, scrubReportText(reportTime(line.At)+" "+line.Attrs, reportLogLine))
		if len(out) == 20 {
			break
		}
	}
	return out
}

func allowed(value string, values ...string) string {
	for _, candidate := range values {
		if value == candidate {
			return value
		}
	}
	return "unknown"
}
func reportTime(value string) string {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
func reportCode(value string) string {
	if value == "" {
		return ""
	}
	for _, stage := range []string{"dns", "tcp", "udp", "tls", "https", "gateway", "transfer", "mtproto", "channel", "route", "proxy"} {
		for _, suffix := range []string{"_ok", "_timeout", "_error"} {
			if value == stage+suffix {
				return value
			}
		}
	}
	if value == "tls_certificate" || value == "cancelled" || value == "mtproto_unavailable" || value == "proxy_eof" || value == "route_foreign_proxy" ||
		value == "discord_not_running" || value == "discord_unsupported" || value == "udp_idle" {
		return value
	}
	if len(value) == 8 && value[:5] == "http_" {
		if n, err := strconv.Atoi(value[5:]); err == nil && n >= 100 && n <= 599 {
			return "http_" + strconv.Itoa(n)
		}
	}
	return "unknown"
}

// Build only permitted fields; raw logs, paths, URLs and configuration never enter this type.
func buildSafeReport(phase string, telegram TelegramState, services []ServiceDiagnostic, routes []TelegramRoute, drivers ...driverDiagnostic) safeReport {
	r := safeReport{Schema: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano), Platform: runtime.GOOS + "/" + runtime.GOARCH, EnginePhase: allowed(phase, "stopped", "starting", "running", "stopping", "failed"), Services: []reportService{}, Routes: []reportRoute{}, Telegram: reportTraffic{Running: telegram.Running, Active: telegram.Active, Connections: telegram.Connections, BytesUp: telegram.BytesUp, BytesDown: telegram.BytesDown, Failures: telegram.Failures, Switches: telegram.Switches, Rejected: telegram.Rejected, Speeds: []SpeedSample{}}}
	for _, s := range services {
		id := allowed(s.ID, "telegram", "telegram-media", "telegram-calls", "telegram-web", "discord-api", "discord-gateway", "discord-cdn", "discord-voice", netcheck.InstagramWeb.ID, netcheck.ThreadsWeb.ID, discordClientDiagnostic, discordGatewayClientDiagnostic, discordCDNClientDiagnostic)
		if id == "unknown" {
			continue
		}
		v := reportService{Service: id, Status: allowed(s.Status, "ok", "fail"), CheckedAt: reportTime(s.CheckedAt), Steps: []reportStep{}}
		browserRoute := netcheck.UsesBrowserRoute(id)
		if browserRoute && s.Route != "" {
			v.Route = allowed(s.Route, netcheck.RouteDirect, netcheck.RouteEvasionProxy, netcheck.RouteDirectFallback, netcheck.RouteSystemProxy, netcheck.RouteUnknown)
			if s.ConfiguredRoute == netcheck.RouteSystemProxy {
				v.ConfiguredRoute = netcheck.RouteSystemProxy
			}
		}
		switch id {
		case netcheck.DiscordAPI.ID, netcheck.DiscordCDN.ID:
			v.Route = netcheck.RouteDirect
		case discordClientDiagnostic, discordGatewayClientDiagnostic, discordCDNClientDiagnostic:
			v.Route = allowed(s.Route, netcheck.RouteDirect, netcheck.RouteEvasionProxy, netcheck.RouteSystemProxy, netcheck.RouteUnknown)
		}
		for _, step := range s.Steps {
			stage := allowed(step.ID, "dns", "tcp", "udp", "tls", "https", "gateway", "transfer", "mtproto", "route", "proxy")
			v.Steps = append(v.Steps, reportStep{Stage: stage, Status: allowed(step.Status, "ok", "fail"), Code: reportCode(step.Code), MS: max(0, step.MS)})
			discordHTTP := (id == netcheck.DiscordAPI.ID || id == discordClientDiagnostic || id == netcheck.DiscordCDN.ID || id == discordCDNClientDiagnostic) && (stage == "https" || stage == "proxy")
			browserCONNECT := browserRoute && stage == "proxy"
			if (discordHTTP || browserCONNECT) && step.HTTPStatus >= 100 && step.HTTPStatus <= 599 {
				v.Steps[len(v.Steps)-1].HTTPStatus = step.HTTPStatus
			}
			if browserCONNECT && step.Code == "proxy_refused" {
				v.Steps[len(v.Steps)-1].Code = step.Code
			}
		}
		r.Services = append(r.Services, v)
	}
	for _, v := range routes {
		kind, _ := strings.CutSuffix(v.Kind, " · медиа")
		r.Routes = append(r.Routes, reportRoute{DC: max(0, v.DC), Media: v.Media, IPv6: v.IPv6, DownBPS: max(0, v.DownBPS), Code: reportCode(v.Code), Transport: allowed(kind, "WSS", "WSS · IPv6", "Резерв WSS", "Резерв WS", "TCP", "TCP · IPv6", "WSS · фиксированный адрес", "WSS · fronting", "VLESS", "Туннель VLESS"), Status: allowed(v.Status, "untested", "checking", "verified", "opened", "cooldown", "failed"), CheckedAt: reportTime(v.CheckedAt), LatencyMS: max(0, v.LatencyMS), Failures: max(0, v.Failures), Stability: min(100, max(0, v.Stability)), Drops: max(0, v.Drops)})
	}
	for _, d := range telegram.Disconnects[max(0, len(telegram.Disconnects)-50):] {
		r.Telegram.Disconnects = append(r.Telegram.Disconnects, reportDisconnect{
			At:              reportTime(d.At),
			Transport:       allowed(d.Transport, "wss", "wss6", "wss_ip", "fronting", "wss_fixed", "wss_front", "relay_wss", "relay_ws", "tcp", "tcp6", "vless"),
			DC:              max(0, d.DC),
			Media:           d.Media,
			Stage:           allowed(d.Stage, "dial", "connect", "first_reply", "relay_read", "relay_write", "switch"),
			Cause:           allowed(d.Cause, "reset", "timeout", "eof", "ws_close", "tls", "dns", "mtproto", "cancelled", "error"),
			DurationMS:      max(0, d.DurationMS),
			BytesDown:       d.BytesDown,
			Recovered:       d.Recovered,
			RecoveryFailure: reportRecoveryFailure(d.RecoveryFailure),
		})
	}
	for _, v := range telegram.Speeds[max(0, len(telegram.Speeds)-120):] {
		if math.IsNaN(v.Up) || math.IsNaN(v.Down) || math.IsInf(v.Up, 0) || math.IsInf(v.Down, 0) {
			continue
		}
		r.Telegram.Speeds = append(r.Telegram.Speeds, SpeedSample{At: reportTime(v.At), Up: max(0, v.Up), Down: max(0, v.Down)})
	}
	if len(drivers) > 0 {
		r.Driver = safeDriverReport(drivers[0])
	}
	return r
}

// safeVersion пропускает только номер релиза: в сборке без -ldflags там "dev".
func safeVersion(v string) string {
	n, ok := parseVersion(v)
	if !ok {
		return "dev"
	}
	return fmt.Sprintf("%d.%d.%d", n[0], n[1], n[2])
}

func safeBuild(v string) string {
	if len(v) == 12 || len(v) == 40 {
		if _, err := hex.DecodeString(v); err == nil {
			return strings.ToLower(v)
		}
	}
	return ""
}

func currentBuild() string {
	if b := safeBuild(appBuild); b != "" {
		return b
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return safeBuild(s.Value)
			}
		}
	}
	return ""
}

func reportRecoveryFailure(v string) string {
	switch v {
	case "partial_frame", "replay_limit", "switch_limit", "cancelled", "switch_timeout", "replacement_failed":
		return v
	default:
		return ""
	}
}

func safeEngineReport(st EngineState) *reportEngine {
	r := &reportEngine{Voice: "unknown", Quic: "unknown", Boost: st.Options.Boost, Restarts: max(0, st.Restarts)}
	if allowedVoice[st.Options.Voice] {
		r.Voice = st.Options.Voice
	}
	if allowedQuic[st.Options.Quic] {
		r.Quic = st.Options.Quic
	}
	if h := st.Hello; h != nil {
		r.Complete, r.Assembled, r.Skipped, r.Retransmits = max(0, h.Complete), max(0, h.Assembled), max(0, h.Skipped), max(0, h.Retransmits)
	}
	return r
}

// safeConflicts оставляет только известные имена: имя чужой службы с подходящим
// бинарником произвольно и в отчёт не попадает.
func safeConflicts(c conflictReport) *reportConflicts {
	knownServiceNames := []string{"zapret", "zapret2", "winws", "winws1", "winws2", "goodbyedpi"}
	known := func(names []string) []string {
		out := []string{}
		for _, name := range names {
			kind := ""
			if rest, ok := strings.CutPrefix(name, "служба "); ok {
				name, kind = rest, "service:"
			}
			switch {
			case strings.Contains(name, "WinDivert"):
				out = append(out, "windivert-stale")
			case isConflictProcess(name) || slices.ContainsFunc(knownServiceNames, func(k string) bool { return strings.EqualFold(k, name) }):
				out = append(out, kind+strings.ToLower(name))
			default:
				out = append(out, kind+"other")
			}
		}
		return out
	}
	return &reportConflicts{Stopped: known(c.Stopped), Failed: known(c.Failed)}
}

func writeReport(path string, report safeReport) error {
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".evasion-report-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, path)
}

func (a *App) ExportDiagnosticReport() (string, error) {
	path, err := wr.SaveFileDialog(a.ctx, wr.SaveDialogOptions{Title: "Сохранить отчёт без секретов", DefaultFilename: "Evasion-report-" + time.Now().Format("20060102-150405") + ".json", Filters: []wr.FileFilter{{DisplayName: "Отчёт JSON", Pattern: "*.json"}}, CanCreateDirectories: true})
	if err != nil || path == "" {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".json"
	}
	a.refreshReportDiagnostics()
	report := a.collectSafeReport()
	if err := writeReport(path, report); err != nil {
		return "", fmt.Errorf("не удалось сохранить отчёт: %w", err)
	}
	return path, nil
}

// SaveLogReport сохраняет журнал подключения текстовым файлом туда, куда
// укажет пользователь. Пустой путь без ошибки — диалог закрыт без выбора.
func (a *App) SaveLogReport() (string, error) {
	path, err := wr.SaveFileDialog(a.ctx, wr.SaveDialogOptions{Title: "Сохранить журнал подключения", DefaultFilename: "Evasion-log-" + time.Now().Format("20060102-150405") + ".txt", Filters: []wr.FileFilter{{DisplayName: "Текст", Pattern: "*.txt"}}, CanCreateDirectories: true})
	if err != nil || path == "" {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".txt"
	}
	if err := os.WriteFile(path, []byte(logReportText(appVersion, time.Now(), a.engine.logHistory())), 0o644); err != nil {
		return "", fmt.Errorf("не удалось сохранить журнал: %w", err)
	}
	return path, nil
}

// CopyLogReport кладёт журнал подключения в буфер обмена и возвращает число
// событий в нём.
func (a *App) CopyLogReport() (int, error) {
	lines := a.engine.logHistory()
	if err := wr.ClipboardSetText(a.ctx, logReportText(appVersion, time.Now(), lines)); err != nil {
		return 0, fmt.Errorf("не удалось скопировать журнал: %w", err)
	}
	return len(lines), nil
}

func logReportText(version string, now time.Time, lines []LogLine) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Evasion %s, журнал подключения\r\nСохранён: %s\r\nСобытий: %d\r\n\r\n", version, now.Format("2006-01-02 15:04:05"), len(lines))
	for _, l := range lines {
		at := l.At
		if t, err := time.Parse(time.RFC3339Nano, l.At); err == nil {
			at = t.Local().Format("15:04:05")
		}
		b.WriteString(strings.TrimSpace(at + " " + l.Level + " " + l.Msg + " " + l.Attrs))
		b.WriteString("\r\n")
	}
	return b.String()
}

// collectSafeReport собирает отчёт без секретов из текущего состояния, ничего
// не проверяя заново. Его же получают разработчики при автоотправке.
func (a *App) collectSafeReport() safeReport {
	engine := a.engine.snapshot()
	report := buildSafeReport(string(engine.Phase), a.GetTelegramState(), a.reportServiceDiagnostics(), a.GetTelegramRoutes(), a.driverDiagnostic())
	report.Version = safeVersion(appVersion)
	report.Build = currentBuild()
	report.Elevated, _ = isElevated()
	report.Engine = safeEngineReport(engine)
	report.TelegramCalls = engine.telegramCalls
	report.DiscordProxy = engine.discordProxyStats
	report.DiscordTCP = reportDiscordTCP(a.engine.logHistory())
	if report.DiscordProxy == nil {
		report.DiscordProxy = discordProxyFileStats(dataDir())
	}
	a.settingsMu.Lock()
	report.PreviousUnclean = a.previousUnclean
	report.Conflicts = safeConflicts(a.conflicts)
	a.settingsMu.Unlock()
	report.Games = safeGameReport(a.GetGameFilter())
	youtube := sanitizeYouTubeHealth(a.youTubeHealth())
	report.YouTube = &youtube
	if engine.Phase == phaseRunning {
		report.MetaReserve = readMetaReserveReport(dataDir(), engine.PID)
	}
	return report
}

type reportDriver struct {
	Status   string          `json:"status"`
	Code     uint32          `json:"code"`
	Services []driverService `json:"services"`
}

func safeDriverReport(d driverDiagnostic) *reportDriver {
	r := &reportDriver{Status: allowed(d.Status, "ok", "warn", "unknown"), Code: safeDriverCode(d.Code), Services: []driverService{}}
	for _, s := range d.Services {
		if s.ID != "windivert" && s.ID != "bfe" && s.ID != "battleye" {
			continue
		}
		r.Services = append(r.Services, driverService{ID: s.ID, State: allowed(s.State, "running", "stopped", "start_pending", "stop_pending", "missing", "unknown"), Start: allowed(s.Start, "boot", "system", "auto", "demand", "disabled", "unknown"), PendingDeletion: s.PendingDeletion, Code: safeDriverCode(s.Code)})
	}
	return r
}
func safeDriverCode(code uint32) uint32 {
	switch code {
	case 2, 3, 5, 87, 126, 577, 1058, 1060, 1068, 1072, 1275, 1753, 0x8032000A:
		return code
	}
	return 0
}

type reportGames struct {
	Transport   GameTransportState `json:"transport"`
	Observation GameAdaptiveState  `json:"observation"`
	Running     bool               `json:"running"`
	Fresh       bool               `json:"fresh"`
	Mode        string             `json:"mode"`
	Protocol    string             `json:"protocol"`
	Adaptive    bool               `json:"adaptive"`
	Processes   []GameProcessState `json:"processes"`
	Stats       GameFilterStats    `json:"stats"`
}

func safeGameReport(v GameFilterView) *reportGames {
	r := &reportGames{Running: v.EngineRunning, Fresh: v.Fresh, Mode: allowed(v.ActiveMode, "off", "auto", "gentle", "balanced", "strong"), Protocol: allowed(v.ActiveProtocol, "both", "tcp", "udp"), Adaptive: v.Settings.Adaptive, Processes: []GameProcessState{}, Stats: v.Stats}
	r.Observation = GameAdaptiveState{Stage: allowed(v.Adaptive.Stage, "watching", "gentle", "balanced", "strong"), Watching: max(0, min(8192, v.Adaptive.Watching)), Helping: max(0, min(8192, v.Adaptive.Helping)), Responsive: max(0, min(8192, v.Adaptive.Responsive))}
	r.Transport = GameTransportState{Stage: allowed(v.Transport.Stage, "idle", "tcp_connecting", "tls_waiting", "exchanging", "tcp_unanswered", "tls_unanswered", "tls_closed", "tcp_closed"), Connecting: max(0, min(8192, v.Transport.Connecting)), TLSWaiting: max(0, min(8192, v.Transport.TLSWaiting)), Responding: max(0, min(8192, v.Transport.Responding)), NoTCPReply: max(0, min(8192, v.Transport.NoTCPReply)), NoTLSReply: max(0, min(8192, v.Transport.NoTLSReply)), TLSClosed: max(0, min(8192, v.Transport.TLSClosed)), TCPClosed: max(0, min(8192, v.Transport.TCPClosed))}
	for _, p := range v.Processes {
		if p.Family != "custom" {
			continue
		}
		r.Processes = append(r.Processes, GameProcessState{Family: p.Family, Launchers: max(0, min(65535, p.Launchers)), Clients: max(0, min(65535, p.Clients)), Helpers: max(0, min(65535, p.Helpers))})
	}
	return r
}
