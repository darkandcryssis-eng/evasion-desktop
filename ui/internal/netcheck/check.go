package netcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/proxy"
)

type Step struct {
	ID         string `json:"id"`
	Stage      string `json:"stage"`
	Status     string `json:"status"`
	MS         int64  `json:"ms"`
	Code       string `json:"code"`
	Detail     string `json:"detail"`
	Advice     string `json:"advice"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}

type Result struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Status          string `json:"status"`
	Summary         string `json:"summary"`
	Advice          string `json:"advice"`
	CheckedAt       string `json:"checkedAt"`
	Route           string `json:"route,omitempty"`
	ConfiguredRoute string `json:"configuredRoute,omitempty"`
	Steps           []Step `json:"steps"`
}

type Endpoint struct {
	ID, Name, Host, Path string
	Gateway              bool
	TransferBytes        int64
}

var DiscordAPI = Endpoint{ID: "discord-api", Name: "Discord · API", Host: "discord.com", Path: "/api/v10/gateway"}
var DiscordGateway = Endpoint{ID: "discord-gateway", Name: "Discord · события", Host: "gateway.discord.gg", Path: "/?v=10&encoding=json", Gateway: true}
var DiscordCDN = Endpoint{ID: "discord-cdn", Name: "Discord · CDN", Host: "cdn.discordapp.com", Path: "/embed/avatars/0.png", TransferBytes: 1 << 10}
var TelegramWeb = Endpoint{ID: "telegram-web", Name: "Telegram · веб-доступ", Host: "web.telegram.org", Path: "/", TransferBytes: 16 << 10}

var InstagramWeb = Endpoint{ID: "instagram-web", Name: "Instagram · веб", Host: "www.instagram.com", Path: "/"}
var ThreadsWeb = Endpoint{ID: "threads-web", Name: "Threads · веб", Host: "www.threads.com", Path: "/"}

// errForeignProxy — системным прокси Windows владеет другая программа.
var errForeignProxy = errors.New("foreign system proxy")

const (
	foreignProxyText   = "В Windows включён чужой прокси (VPN-клиент): браузер идёт через него, а не через Evasion"
	foreignProxyAdvice = "Выключите прокси во VPN-клиенте (например, Happ) или в «Параметры → Сеть и Интернет → Прокси-сервер» и повторите."
)

func UsesBrowserRoute(id string) bool {
	return id == InstagramWeb.ID || id == ThreadsWeb.ID
}

func Failure(stage string, err error) (string, string, string) {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var timeout net.Error
	switch {
	case stage == "route" && errors.Is(err, errForeignProxy):
		return "route_foreign_proxy", foreignProxyText, foreignProxyAdvice
	case stage == "route" && errors.Is(err, ErrDiscordNotRunning):
		return "discord_not_running", "Discord.exe не запущен", ""
	case stage == "route" && errors.Is(err, ErrDiscordUnsupported):
		return "discord_unsupported", "Маршрут Discord.exe не поддерживается на этой платформе", ""
	case errors.Is(err, context.Canceled):
		return "cancelled", "Проверка отменена", "Запустите проверку повторно."
	case errors.As(err, &dns):
		return "dns_error", "DNS не смог определить адрес сервиса", "Проверьте DNS в Windows и повторите проверку."
	case errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &host):
		return "tls_certificate", "Сертификат сервиса не прошёл проверку", "Проверьте дату компьютера, антивирус и HTTPS-фильтрацию."
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return stage + "_timeout", "Сервис не ответил на этапе «" + stageName(stage) + "»", "Включите обход и повторите. Причиной может быть фильтрация или недоступность маршрута."
	default:
		return stage + "_error", "Сбой на этапе «" + stageName(stage) + "»", "Проверьте подключение и повторите с включённым обходом."
	}
}

func stageName(id string) string {
	switch id {
	case "dns":
		return "DNS"
	case "tcp":
		return "TCP"
	case "udp":
		return "UDP"
	case "route":
		return "маршрут браузера"
	case "proxy":
		return "прокси"
	case "tls":
		return "TLS"
	case "https":
		return "HTTPS"
	case "gateway":
		return "WebSocket"
	case "transfer":
		return "передача данных"
	default:
		return "MTProto"
	}
}

// Check validates public endpoints without credentials, cookies or account access.
func Check(parent context.Context, endpoint Endpoint) Result {
	network := defaultProbeNetwork()
	if UsesBrowserRoute(endpoint.ID) {
		network.route = func(ctx context.Context, target string) (ProxyRoute, error) {
			address, err := browserRoute(ctx, target)
			return ProxyRoute{Kind: RouteEvasionProxy, Address: address}, err
		}
	}
	return check(parent, endpoint, network)
}

// CheckDiscordClient probes a Discord endpoint without falling back from the
// route selected for Discord.exe.
func CheckDiscordClient(parent context.Context, endpoint Endpoint, route func(context.Context, string) (ProxyRoute, error)) Result {
	network := defaultProbeNetwork()
	network.route = route
	network.requireProxy = true
	return check(parent, endpoint, network)
}

func defaultProbeNetwork() probeNetwork {
	return probeNetwork{lookup: net.DefaultResolver.LookupIPAddr, dial: (&net.Dialer{}).DialContext, tlsConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
}

type probeNetwork struct {
	lookup       func(context.Context, string) ([]net.IPAddr, error)
	dial         func(context.Context, string, string) (net.Conn, error)
	tlsConfig    *tls.Config
	route        func(context.Context, string) (ProxyRoute, error)
	requireProxy bool
}

func check(parent context.Context, endpoint Endpoint, network probeNetwork) (result Result) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	result = Result{ID: endpoint.ID, Name: endpoint.Name, Status: "ok", Summary: "Сервис отвечает", CheckedAt: time.Now().Format(time.RFC3339Nano), Steps: []Step{}}
	run := func(id string, operation func() error) bool {
		start := time.Now()
		err := operation()
		stage := id
		if id == "https" || id == "gateway" {
			stage = "http"
		}
		step := Step{ID: id, Stage: stage, Status: "ok", MS: time.Since(start).Milliseconds(), Code: id + "_ok", Detail: stageName(id) + ": ответ получен"}
		if err != nil {
			step.Status = "fail"
			step.Code, step.Detail, step.Advice = Failure(id, err)
			result.Status, result.Summary, result.Advice = "fail", step.Detail, step.Advice
		}
		result.Steps = append(result.Steps, step)
		return err == nil
	}
	target := net.JoinHostPort(endpoint.Host, "443")
	var raw net.Conn
	if network.route != nil {
		var route ProxyRoute
		result.Route = RouteUnknown
		var foreign bool
		if !run("route", func() error {
			var err error
			route, err = network.route(ctx, "https://"+endpoint.Host+endpoint.Path)
			if errors.Is(err, errForeignProxy) {
				// Браузер идёт через чужой прокси, но путь Evasion (прямой под
				// обходом) всё равно проверяется: иначе сервис значился бы
				// сбойным, даже когда Evasion его открывает.
				foreign = true
				return nil
			}
			return err
		}) {
			return result
		}
		result.Route = RouteDirect
		if foreign {
			step := &result.Steps[len(result.Steps)-1]
			step.Code, step.Detail = "route_foreign_proxy", foreignProxyText
			result.ConfiguredRoute = RouteSystemProxy
			defer func() {
				if result.Status == "ok" {
					result.Summary = "Через Evasion отвечает, но браузер идёт через чужой прокси (VPN-клиент), а не через Evasion"
					result.Advice = foreignProxyAdvice
				}
			}()
		}
		if route.Address != "" {
			result.Route = route.Kind
			var proxyConn net.Conn
			dialProxy := func() error {
				dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				var err error
				proxyConn, err = network.dial(dialCtx, "tcp", route.Address)
				return err
			}
			var err error
			if network.requireProxy {
				if !run("tcp", dialProxy) {
					return result
				}
			} else {
				err = dialProxy()
			}
			if err == nil {
				var status int
				var connectErr error
				ok := run("proxy", func() error {
					raw, status, connectErr = connectProbeProxy(ctx, proxyConn, route, target)
					if UsesBrowserRoute(endpoint.ID) && connectErr != nil && status == 0 {
						deadline, _ := ctx.Deadline()
						var timeout net.Error
						if !time.Now().Before(deadline) || errors.Is(connectErr, os.ErrDeadlineExceeded) ||
							(errors.As(connectErr, &timeout) && timeout.Timeout()) {
							connectErr = context.DeadlineExceeded
						}
					}
					return connectErr
				})
				step := &result.Steps[len(result.Steps)-1]
				step.HTTPStatus = status
				if !ok {
					if UsesBrowserRoute(endpoint.ID) {
						switch {
						case status != 0:
							step.Code = "proxy_refused"
							step.Detail = "Прокси отклонил CONNECT: HTTP " + strconv.Itoa(status)
						case errors.Is(connectErr, io.EOF), errors.Is(connectErr, io.ErrUnexpectedEOF),
							errors.Is(connectErr, io.ErrClosedPipe), errors.Is(connectErr, net.ErrClosed):
							step.Code = "proxy_eof"
							step.Detail = "Прокси закрыл соединение без ответа на CONNECT"
						}
						result.Summary = step.Detail
					} else if network.requireProxy && (errors.Is(connectErr, io.EOF) || errors.Is(connectErr, io.ErrUnexpectedEOF)) {
						step.Code = "proxy_eof"
					}
					return result
				}
			} else {
				// PAC: PROXY ...; DIRECT.
				result.Route = RouteDirectFallback
			}
		}
	}
	if raw == nil {
		if !run("dns", func() error { _, err := network.lookup(ctx, endpoint.Host); return err }) {
			return result
		}
		if !run("tcp", func() error {
			var err error
			raw, err = network.dial(ctx, "tcp", target)
			return err
		}) {
			return result
		}
	}
	defer raw.Close()
	tlsConfig := network.tlsConfig.Clone()
	tlsConfig.ServerName = endpoint.Host
	secure := tls.Client(raw, tlsConfig)
	if !run("tls", func() error { return secure.HandshakeContext(ctx) }) {
		return result
	}
	stop := context.AfterFunc(ctx, func() { _ = secure.Close() })
	defer stop()
	if endpoint.Gateway {
		if !run("gateway", func() error {
			dialer := websocket.Dialer{NetDialTLSContext: func(context.Context, string, string) (net.Conn, error) { return secure, nil }, HandshakeTimeout: 5 * time.Second}
			conn, response, err := dialer.DialContext(ctx, "wss://"+endpoint.Host+endpoint.Path, nil)
			if response != nil && response.Body != nil {
				defer response.Body.Close()
			}
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetReadLimit(16 << 10)
			var hello struct {
				Op int `json:"op"`
				D  struct {
					Heartbeat float64 `json:"heartbeat_interval"`
				} `json:"d"`
			}
			if err := conn.ReadJSON(&hello); err != nil {
				return err
			}
			if hello.Op != 10 || hello.D.Heartbeat <= 0 {
				return errors.New("unexpected gateway hello")
			}
			return nil
		}) {
			return result
		}
		result.Summary = "Канал событий Discord отвечает"
		result.Advice = "Вход в аккаунт и голосовой UDP-канал этой проверкой не проверяются."
		return result
	}
	var status int
	var response *http.Response
	transport := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return secure, nil }, DisableKeepAlives: true, ForceAttemptHTTP2: false}
	defer transport.CloseIdleConnections()
	ok := run("https", func() error {
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint.Host+endpoint.Path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "Evasion-Diagnostics/1")
		if endpoint.TransferBytes > 0 {
			req.Header.Set("Accept-Encoding", "identity")
		}
		response, err = client.Do(req)
		if err != nil {
			return err
		}
		status = response.StatusCode
		if status < 200 || status >= 400 {
			return errors.New("http status")
		}
		if endpoint.ID == "discord-api" {
			var payload struct {
				URL string `json:"url"`
			}
			if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&payload); err != nil {
				return err
			}
			if payload.URL != "wss://gateway.discord.gg" && payload.URL != "wss://gateway.discord.gg/" {
				return errors.New("unexpected gateway endpoint")
			}
		}
		return nil
	})
	if response != nil {
		defer response.Body.Close()
	}
	result.Steps[len(result.Steps)-1].HTTPStatus = status
	if !ok {
		if status != 0 && (status < 200 || status >= 400) {
			last := &result.Steps[len(result.Steps)-1]
			last.Code = "http_" + strconv.Itoa(status)
			last.Detail = "Сервис ответил HTTP " + strconv.Itoa(status)
			last.Advice = "Связь установлена, но сервер ограничил запрос. Повторите позже; это не означает сбой DPI."
			result.Summary, result.Advice = last.Detail, last.Advice
		}
		return result
	}
	if status == http.StatusOK && endpoint.TransferBytes > 0 && response.ContentLength != 0 {
		want := endpoint.TransferBytes
		if response.ContentLength > 0 {
			want = min(want, response.ContentLength)
		}
		run("transfer", func() error {
			_, err := io.CopyN(io.Discard, response.Body, want)
			if errors.Is(err, io.EOF) && response.ContentLength < 0 {
				return nil
			}
			return err
		})
	}
	return result
}

func connectProbeProxy(ctx context.Context, conn net.Conn, route ProxyRoute, target string) (net.Conn, int, error) {
	switch route.Scheme {
	case "https":
		host, _, _ := net.SplitHostPort(route.Address)
		secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, 0, err
		}
		conn = secure
	case "socks5":
		dialer, err := proxy.SOCKS5("tcp", route.Address, nil, connectedDialer{conn})
		if err != nil {
			_ = conn.Close()
			return nil, 0, err
		}
		tunnel, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
		return tunnel, 0, err
	}
	return connectProxy(ctx, conn, target)
}

type connectedDialer struct{ conn net.Conn }

func (d connectedDialer) Dial(string, string) (net.Conn, error) { return d.conn, nil }
func (d connectedDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}
