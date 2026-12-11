package main

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/hops"
	"github.com/fitting-1c/evasion/internal/inbound"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// Явная шкала приоритетов WinDivert единого пакетного конвейера:
// хендлы не делят один приоритет и имеют детерминированный порядок обработки.
const (
	pipelinePriorityYouTubeDNS   int16 = 900
	pipelinePrioritySynAckWSize  int16 = 200
	pipelinePriorityTCPRedirect  int16 = 150
	pipelinePriorityTCPIntercept int16 = 0
	pipelinePriorityUDPQUIC      int16 = -100
	pipelinePriorityUDPVoice     int16 = -200
	pipelinePriorityYouTubeSend  int16 = -3000
)

var (
	// synAckWSizeFilter — узкий фильтр входящих SYN+ACK (без обычных данных),
	// открывается только при явно включённом syn_ack_wsize.
	synAckWSizeFilter = "inbound and tcp and tcp.Syn and tcp.Ack and " +
		makePortPredicate("tcp.SrcPort", interceptPortList) + " and not impostor"

	// unifiedInboundWithMediaFilter — единый SNIFF-фильтр входящего TCP:
	// объединяет наблюдение SYN-ACK (TTL + MSS), RST и 16-КБ отсечки видео
	// YouTube в один дескриптор WinDivert вместо двух конкурирующих.
	unifiedInboundWithMediaFilter = "inbound and tcp and not impostor and (" +
		"(((tcp.Syn and tcp.Ack) or tcp.Rst) and " + makePortPredicate("tcp.SrcPort", interceptPortList) + ")" +
		" or (tcp.SrcPort == 443 and (tcp.PayloadLength > 0 or tcp.Fin))" +
		")"
)

// packetPipeline управляет жизненным циклом всех дескрипторов WinDivert
// контура перехвата и гарантирует их единую идемпотентную остановку в LIFO-порядке.
type packetPipeline struct {
	mu    sync.Mutex
	stops []func()
	once  sync.Once
}

func (p *packetPipeline) add(stop func()) {
	if stop == nil {
		return
	}
	p.mu.Lock()
	p.stops = append(p.stops, stop)
	p.mu.Unlock()
}

func (p *packetPipeline) close() {
	p.once.Do(func() {
		p.mu.Lock()
		stops := append([]func(){}, p.stops...)
		p.stops = nil
		p.mu.Unlock()
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	})
}

func inboundObserverFilter(withYouTubeMedia bool) string {
	if withYouTubeMedia {
		return unifiedInboundWithMediaFilter
	}
	return inboundObserveFilter
}

// startUnifiedInboundObserver открывает ОДИН SNIFF-дескриптор WinDivert для
// всех входящих TCP-наблюдений: TTL и MSS на SYN-ACK, RST для ротации стратегий
// и 16-КБ детектор зависания медиапотоков YouTube (если youtube != nil).
func startUnifiedInboundObserver(
	ctx context.Context,
	engine *intercept.Engine,
	youtube *youtubeMux,
	logger *slog.Logger,
	diag *connDiag,
) func() {
	filter := inboundObserverFilter(youtube != nil)
	handle, err := windivert.Observe(filter)
	if err != nil {
		logger.Warn("единое наблюдение входящих TCP недоступно; TTL/MSS останутся резервными", "ошибка", err)
		return func() {}
	}
	return runUnifiedInboundObserver(ctx, handle, engine, youtube, logger, diag)
}

func runUnifiedInboundObserver(
	ctx context.Context,
	handle interface {
		capture.PacketSource
		Close() error
	},
	engine *intercept.Engine,
	youtube *youtubeMux,
	logger *slog.Logger,
	diag *connDiag,
) func() {
	obsCtx, cancel := context.WithCancel(ctx)
	var closeOnce sync.Once
	closeHandle := func() {
		closeOnce.Do(func() { _ = handle.Close() })
	}
	stopOnCancel := context.AfterFunc(obsCtx, closeHandle)

	if youtube != nil {
		youtube.mu.Lock()
		youtube.mediaStalls.enabled = true
		youtube.mu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		defer closeHandle()
		if youtube != nil {
			defer func() {
				youtube.mu.Lock()
				youtube.mediaStalls.enabled = false
				youtube.mediaStalls.reset()
				youtube.mu.Unlock()
			}()
		}

		onRST := func(remote netip.AddrPort, localPort uint16, ttl uint8) {
			if engine != nil {
				if sni, strategy, ok := engine.DesyncSNI(remote, localPort); ok && diag != nil {
					diag.reset(sni, strategy, remote.Addr(), ttl)
				}
				engine.OnInboundRST(remote, localPort)
			}
		}
		var onSynAck func(netip.Addr, uint8)
		if diag != nil {
			onSynAck = diag.synAck
		}
		var onSynAckMSS func(netip.AddrPort, uint16, uint16)
		if engine != nil {
			onSynAckMSS = engine.OnInboundSynAckMSS
		}

		for obsCtx.Err() == nil {
			pkt, err := handle.Recv()
			if err != nil {
				if obsCtx.Err() == nil && logger != nil {
					logger.Warn("единое наблюдение входящих TCP остановлено", "ошибка", err)
				}
				return
			}
			inbound.ObservePacket(pkt, hops.Default, onRST, onSynAck, onSynAckMSS)
			if youtube != nil {
				youtube.observeMediaPacket(pkt)
			}
		}
	}()

	if youtube != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-obsCtx.Done():
					return
				case <-ticker.C:
					youtube.mu.Lock()
					wake := youtube.mediaStalls.sweep(time.Now())
					youtube.mu.Unlock()
					if wake {
						youtube.wakeForMediaStall()
					}
				}
			}
		}()
	}

	return func() {
		cancel()
		stopOnCancel()
		closeHandle()
		wg.Wait()
	}
}

// startSynAckWSize открывает узкий перехватчик SYN-ACK для ограничения TCP Window
// только при явно включённом cfg.Window > 0 (и вне режима наблюдения).
func startSynAckWSize(ctx context.Context, cfg config.SynAckWSizeConfig, observe bool, logger *slog.Logger) func() {
	if cfg.Window == 0 || observe {
		return func() {}
	}
	handle, err := windivert.OpenScopedPriority(synAckWSizeFilter, pipelinePrioritySynAckWSize)
	if err != nil {
		if logger != nil {
			logger.Warn("wsize на SYN-ACK недоступен", "ошибка", err)
		}
		return func() {}
	}
	wcfg := inbound.WSizeConfig{
		Window:      cfg.Window,
		ScaleFactor: cfg.ScaleFactor,
	}
	if logger != nil {
		logger.Info("включён узкий wsize на SYN-ACK", "window", cfg.Window, "scale_factor", cfg.ScaleFactor)
	}
	return startPacketCapture(ctx, handle, func(ctx context.Context) {
		if err := inbound.RunWSize(ctx, handle, handle, wcfg); err != nil && ctx.Err() == nil && logger != nil {
			logger.Warn("wsize на SYN-ACK остановлен", "ошибка", err)
		}
	})
}
