package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/youtubeproxy"
)

// defaultYouTubeTunnelListen — loopback-прокси YouTube мимо стороннего VPN.
const defaultYouTubeTunnelListen = "127.0.0.1:17658"

// youtubeBypass — локальный прокси YouTube на случай стороннего VPN. Браузер
// получает его через PAC только для узлов YouTube. Основной путь — мимо VPN,
// через физический адаптер и под обход: так видео идёт на полной скорости
// провайдера, а не через VPN-сервер. Запасные пути — VPN и BYO-Gateway.
type youtubeBypass struct {
	Listen  string
	Router  *youtubeproxy.Router
	tunnel  youtubeproxy.DialContextFunc
	gateway tunnel.TunnelDialer
	cancel  context.CancelFunc
	done    chan struct{}
	once    sync.Once
	restore func()
}

// netbind.Dialer выбирает IPv4 для tcp. Уточняем семейство до DNS, чтобы
// не ждать AAAA, который этот адаптер всё равно не сможет использовать.
func youtubePhysicalDial(dial dnsshield.DialFunc) dnsshield.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" {
			network = "tcp4"
		}
		return dial(ctx, network, addr)
	}
}

func startYouTubeBypass(parent context.Context, mux *youtubeMux, gateway tunnel.TunnelDialer, listen, stateDir string, logger *slog.Logger) (*youtubeBypass, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси YouTube: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	dialTunnel := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	// Прокси и проверки используют один адаптер и один кэш DNS.
	b := newYouTubeBypass(mux, mux.dial, dialTunnel, gateway)
	b.Listen, b.cancel, b.done = ln.Addr().String(), cancel, make(chan struct{})
	b.restore, err = installYouTubePAC(windowsPACSettings{}, filepath.Join(stateDir, "youtube-pac-backup.json"), "http://"+b.Listen+"/proxy.pac")
	if err != nil {
		_ = ln.Close()
		cancel()
		return nil, err
	}
	server := &youtubeproxy.Server{Router: b.Router, Logger: logger, PAC: youtubeproxy.PAC(b.Listen)}
	go func() {
		_ = server.Serve(ctx, ln)
		close(b.done)
	}()
	return b, nil
}

func newYouTubeBypass(mux *youtubeMux, direct, dialTunnel youtubeproxy.DialContextFunc, gateway tunnel.TunnelDialer) *youtubeBypass {
	b := &youtubeBypass{gateway: gateway}
	b.tunnel = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialTunnel(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return mux.lease(conn, youtubeTunnelLease), nil
	}
	observe := func(dial youtubeproxy.DialContextFunc) youtubeproxy.DialContextFunc {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err == nil {
				host, _, _ := net.SplitHostPort(addr)
				mux.NoteTunneledMedia(host)
			}
			return conn, err
		}
	}
	b.Router = &youtubeproxy.Router{Direct: direct, Tunnel: observe(b.tunnel)}
	if gateway != nil {
		b.Router.Gateway = observe(gateway.DialContext)
	}
	return b
}

func (b *youtubeBypass) bindRecovery(monitor *youtubeRecovery, logger *slog.Logger) {
	monitor.tunnelMeasure = b.Measure
	monitor.setGatewayMeasure(b.gateway)
	monitor.route = func(enabled bool) {
		monitor.routeName = "vpn"
		if enabled && monitor.onGateway {
			b.Router.SetGateway()
			monitor.routeName = "byo_gateway"
			logger.Warn("YouTube: прямой обход мимо VPN нестабилен, включён резерв BYO-Gateway")
			return
		}
		b.Router.SetTunnel(enabled)
		if enabled {
			logger.Warn("YouTube: прямой обход мимо VPN нестабилен, новые соединения идут через VPN")
		} else {
			logger.Info("YouTube: прямой обход восстановлен, новые соединения идут мимо VPN")
		}
	}
}

// Measure проверяет запасной путь (через VPN): сайт, превью и видеосеть.
func (b *youtubeBypass) Measure(ctx context.Context, media string, short bool) []youtubeCheck {
	return measureYouTubeReserve(ctx, b.tunnel, media, short)
}

func (b *youtubeBypass) Close() {
	b.once.Do(func() {
		b.cancel()
		<-b.done
		b.restore()
	})
}
