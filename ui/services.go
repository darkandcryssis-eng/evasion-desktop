package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
	"github.com/fitting-1c/evasion-ui/internal/tgproxy"
)

type ServiceStep struct {
	ID         string `json:"id"`
	Stage      string `json:"stage,omitempty"`
	Status     string `json:"status"`
	MS         int64  `json:"ms"`
	Code       string `json:"code"`
	Detail     string `json:"detail"`
	Advice     string `json:"advice"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}
type ServiceDiagnostic struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Status          string        `json:"status"`
	Summary         string        `json:"summary"`
	Advice          string        `json:"advice"`
	CheckedAt       string        `json:"checkedAt"`
	Route           string        `json:"route,omitempty"`
	ConfiguredRoute string        `json:"configuredRoute,omitempty"`
	Steps           []ServiceStep `json:"steps"`
}
type TelegramRoute struct {
	DC        int    `json:"dc"`
	Media     bool   `json:"media"`
	IPv6      bool   `json:"ipv6,omitempty"`
	DownBPS   int64  `json:"downBps,omitempty"`
	Code      string `json:"code"`
	Reason    string `json:"reason"`
	ID        string `json:"id"`
	Host      string `json:"host"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latencyMs"`
	Failures  int    `json:"failures"`
	Stability int    `json:"stability"`
	Drops     int    `json:"drops"`
	CheckedAt string `json:"checkedAt"`
	RetryAt   string `json:"retryAt"`
}
type SpeedSample struct {
	At   string  `json:"at"`
	Up   float64 `json:"up"`
	Down float64 `json:"down"`
}

func routeViews(routes []tgproxy.RouteStatus) []TelegramRoute {
	out := make([]TelegramRoute, 0, len(routes))
	for _, r := range routes {
		out = append(out, TelegramRoute{DC: r.DC, Media: r.Media, IPv6: r.IPv6, DownBPS: r.DownBPS, Code: r.Code, Reason: r.Reason, ID: r.ID, Host: r.Host, Kind: r.Kind, Status: r.Status, LatencyMS: r.LatencyMS, Failures: r.Failures, Stability: r.Stability, Drops: r.Drops, CheckedAt: r.CheckedAt, RetryAt: r.RetryAt})
	}
	return out
}

func serviceView(r netcheck.Result) ServiceDiagnostic {
	out := ServiceDiagnostic{ID: r.ID, Name: r.Name, Status: r.Status, Summary: r.Summary, Advice: r.Advice, CheckedAt: r.CheckedAt, Route: r.Route, ConfiguredRoute: r.ConfiguredRoute, Steps: []ServiceStep{}}
	for _, s := range r.Steps {
		out.Steps = append(out.Steps, ServiceStep{ID: s.ID, Stage: s.Stage, Status: s.Status, MS: s.MS, Code: s.Code, Detail: s.Detail, Advice: s.Advice, HTTPStatus: s.HTTPStatus})
	}
	return out
}

func (a *App) serviceContext() (context.Context, context.CancelFunc) {
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, 16*time.Second)
}

func (a *App) checkRoutes(ctx context.Context) []TelegramRoute {
	a.telegramMu.Lock()
	server := a.telegram
	cfg, err := readTelegramSettings(telegramSettingsPath())
	a.telegramMu.Unlock()
	if err != nil {
		return []TelegramRoute{}
	}
	var routes []tgproxy.RouteStatus
	if server != nil && server.Running() {
		routes = server.CheckRoutes(ctx)
	} else {
		routes = tgproxy.CheckRoutes(ctx, cfg.Community)
	}
	views := routeViews(routes)
	a.reportMu.Lock()
	a.routeResults = views
	a.reportMu.Unlock()
	return views
}

func (a *App) GetTelegramRoutes() []TelegramRoute {
	a.telegramMu.Lock()
	server := a.telegram
	a.telegramMu.Unlock()
	if server != nil && server.Running() {
		return routeViews(server.Routes())
	}
	a.reportMu.Lock()
	defer a.reportMu.Unlock()
	return append([]TelegramRoute{}, a.routeResults...)
}

func (a *App) CheckTelegramRoutes() ([]TelegramRoute, error) {
	if !a.serviceMu.TryLock() {
		return nil, errors.New("проверка уже выполняется")
	}
	defer a.serviceMu.Unlock()
	ctx, cancel := a.serviceContext()
	defer cancel()
	return a.checkRoutes(ctx), nil
}

func (a *App) GetServiceDiagnostics() []ServiceDiagnostic {
	a.reportMu.Lock()
	defer a.reportMu.Unlock()
	return append([]ServiceDiagnostic{}, a.serviceResults...)
}

const (
	discordClientDiagnostic        = "discord-api-client"
	discordGatewayClientDiagnostic = "discord-gateway-client"
	discordCDNClientDiagnostic     = "discord-cdn-client"
)

func (a *App) reportServiceDiagnostics() []ServiceDiagnostic {
	a.reportMu.Lock()
	defer a.reportMu.Unlock()
	results := append([]ServiceDiagnostic{}, a.serviceResults...)
	for _, r := range []ServiceDiagnostic{a.discordClientResult, a.discordGatewayClientResult, a.discordCDNClientResult} {
		if r.ID != "" {
			results = append(results, r)
		}
	}
	return results
}

func (a *App) RunServiceDiagnostics() ([]ServiceDiagnostic, error) {
	if !a.serviceMu.TryLock() {
		return nil, errors.New("проверка уже выполняется")
	}
	defer a.serviceMu.Unlock()
	return a.runServiceDiagnostics(), nil
}

func (a *App) refreshReportDiagnostics() {
	a.serviceMu.Lock()
	defer a.serviceMu.Unlock()
	a.runServiceDiagnostics()
}

func (a *App) runServiceDiagnostics() []ServiceDiagnostic {
	ctx, cancel := a.serviceContext()
	defer cancel()
	endpoints := []netcheck.Endpoint{netcheck.TelegramWeb, netcheck.DiscordAPI, netcheck.DiscordGateway, netcheck.DiscordCDN, netcheck.InstagramWeb, netcheck.ThreadsWeb}
	results := make([]ServiceDiagnostic, len(endpoints)+4)
	var wg sync.WaitGroup
	var discordClient, discordGatewayClient, discordCDNClient ServiceDiagnostic
	proxy, _ := a.engine.discordProxyAddress()
	clientRoute := func(ctx context.Context, target string) (netcheck.ProxyRoute, error) {
		return discordClientRoute(ctx, proxy, target)
	}
	wg.Go(func() {
		discordClient = serviceView(netcheck.CheckDiscordClient(ctx, netcheck.DiscordAPI, clientRoute))
		discordClient.ID = discordClientDiagnostic
	})
	wg.Go(func() {
		discordGatewayClient = serviceView(netcheck.CheckDiscordClient(ctx, netcheck.DiscordGateway, clientRoute))
		discordGatewayClient.ID = discordGatewayClientDiagnostic
	})
	wg.Go(func() {
		discordCDNClient = serviceView(netcheck.CheckDiscordClient(ctx, netcheck.DiscordCDN, clientRoute))
		discordCDNClient.ID = discordCDNClientDiagnostic
	})
	for i, endpoint := range endpoints {
		wg.Add(1)
		go func(i int, endpoint netcheck.Endpoint) {
			defer wg.Done()
			results[i+2] = serviceView(netcheck.Check(ctx, endpoint))
		}(i, endpoint)
	}
	started := time.Now()
	routes := a.checkRoutes(ctx)
	tgMessages, tgMedia := telegramProtocolDiagnostics(routes, started)
	results[0] = tgMessages
	results[1] = tgMedia
	engine := a.engine.snapshot()
	warpOff := false
	for _, id := range engine.Options.servicesOff() {
		if id == "voice-warp" || id == "discord" {
			warpOff = true
		}
	}
	results[len(results)-2] = discordVoiceDiagnostic(engine.Phase == phaseRunning, warpOff, a.engine.logHistory())
	results[len(results)-1] = telegramCallsDiagnostic(engine.Phase == phaseRunning, engine.telegramCalls)
	wg.Wait()
	a.reportMu.Lock()
	a.serviceResults = results
	a.discordClientResult = discordClient
	a.discordGatewayClientResult = discordGatewayClient
	a.discordCDNClientResult = discordCDNClient
	a.reportMu.Unlock()
	return results
}

func telegramProtocolDiagnostics(routes []TelegramRoute, started time.Time) (messages, media ServiceDiagnostic) {
	statusRoutes := make([]tgproxy.RouteStatus, 0, len(routes))
	for _, r := range routes {
		statusRoutes = append(statusRoutes, tgproxy.RouteStatus{
			DC:        r.DC,
			Media:     r.Media,
			IPv6:      r.IPv6,
			ID:        r.ID,
			Host:      r.Host,
			Status:    r.Status,
			LatencyMS: r.LatencyMS,
			CheckedAt: r.CheckedAt,
		})
	}
	summary := tgproxy.SummarizeDCHealth(statusRoutes, started)
	now := time.Now().Format(time.RFC3339Nano)

	build := func(id, name string, isMedia bool) ServiceDiagnostic {
		var okDCs []string
		var ipv6DCs []string
		var bestMS int64
		for _, dc := range summary {
			ok := dc.MessagesOK
			ms := dc.MessagesLatencyMS
			if isMedia {
				ok = dc.MediaOK
				ms = dc.MediaLatencyMS
			}
			if ok {
				okDCs = append(okDCs, fmt.Sprintf("DC%d", dc.DC))
				if ms > 0 && (bestMS == 0 || ms < bestMS) {
					bestMS = ms
				}
			}
			if dc.IPv6OK {
				ipv6DCs = append(ipv6DCs, fmt.Sprintf("DC%d", dc.DC))
			}
		}
		if len(okDCs) > 0 {
			detail := "Подтверждён MTProto: " + strings.Join(okDCs, ", ")
			if len(ipv6DCs) > 0 {
				detail += " (IPv6: " + strings.Join(ipv6DCs, ", ") + ")"
			}
			return ServiceDiagnostic{
				ID:        id,
				Name:      name,
				Status:    "ok",
				Summary:   fmt.Sprintf("Отвечают %d из %d дата-центров (%s)", len(okDCs), len(summary), strings.Join(okDCs, ", ")),
				Advice:    "Проверены DC1–DC5 без входа в аккаунт. Голосовые и видеозвонки проверяются отдельно (UDP).",
				CheckedAt: now,
				Steps:     []ServiceStep{{ID: "mtproto", Status: "ok", Code: "mtproto_ok", MS: bestMS, Detail: detail}},
			}
		}
		return ServiceDiagnostic{
			ID:        id,
			Name:      name,
			Status:    "fail",
			Summary:   "Ни один дата-центр DC1–DC5 не подтвердил MTProto",
			Advice:    "Включите обход, разрешите резервные узлы и повторите проверку.",
			CheckedAt: now,
			Steps:     []ServiceStep{{ID: "mtproto", Status: "fail", Code: "mtproto_unavailable", Detail: "Нет подтверждённого ответа MTProto по DC1–DC5"}},
		}
	}

	return build("telegram", "Telegram · сообщения", false), build("telegram-media", "Telegram · медиа", true)
}

func telegramCallsDiagnostic(running bool, calls *reportTelegramCalls) ServiceDiagnostic {
	status, text := telegramCallsVerdict(running, calls)
	code := "udp_ok"
	stepStatus := "ok"
	switch status {
	case "fail":
		code = "udp_timeout"
		stepStatus = "fail"
	case "unknown":
		code = "udp_idle"
		stepStatus = "unknown"
	}
	return ServiceDiagnostic{
		ID:        "telegram-calls",
		Name:      "Telegram · звонки (UDP)",
		Status:    status,
		Summary:   text,
		CheckedAt: time.Now().Format(time.RFC3339Nano),
		Steps:     []ServiceStep{{ID: "udp", Status: stepStatus, Code: code, Detail: text}},
	}
}

func discordVoiceDiagnostic(running, warpOff bool, logs []LogLine) ServiceDiagnostic {
	status, text := voiceVerdict(running, warpOff, logs)
	code := "udp_ok"
	stepStatus := "ok"
	switch status {
	case "fail":
		code = "udp_timeout"
		stepStatus = "fail"
	case "unknown":
		code = "udp_idle"
		stepStatus = "unknown"
	}
	return ServiceDiagnostic{
		ID:        "discord-voice",
		Name:      "Discord · голос (UDP)",
		Status:    status,
		Summary:   text,
		CheckedAt: time.Now().Format(time.RFC3339Nano),
		Steps:     []ServiceStep{{ID: "udp", Status: stepStatus, Code: code, Detail: text}},
	}
}
