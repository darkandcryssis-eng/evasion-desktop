package main

import (
	"context"
	"log/slog"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// ipListDesyncPriority — раньше игрового фильтра и туннеля звонков Telegram:
// ложные пакеты должны уйти до первого настоящего.
const ipListDesyncPriority = 800

// ipListDesyncFilter — всё, что идёт к адресам из своего списка, кроме того, что
// уже обрабатывает основной движок: TLS на HTTPS-портах (там работает
// ipListProvider), DNS и QUIC. Так список работает как ipset в zapret — для игр
// и программ на любых портах, по UDP и TCP, а не только для HTTPS.
func ipListDesyncFilter(set *iplist.Set) string {
	dst := set.DestinationFilter()
	if dst == "" {
		return ""
	}
	return "outbound and not loopback and not impostor and " + dst +
		" and ((udp and udp.DstPort != 53 and udp.DstPort != 443) or (tcp and not " + interceptPorts + "))"
}

// sinkFunc — PacketSink из функции.
type sinkFunc func(capture.Packet) error

func (f sinkFunc) Send(p capture.Packet) error { return f(p) }

// anyOwner — для списка IP владелец сокета не важен: решает адрес назначения.
type anyOwner struct{}

func (anyOwner) Owns(string, uint16) bool { return true }

// newIPListProcessor — те же ложные пакеты, что у игрового фильтра в сильном
// режиме (до 3 первых пакетов соединения, по 6 копий), как
// --dpi-desync=fake --dpi-desync-any-protocol у zapret для ipset.
func newIPListProcessor() *gamefilter.Processor {
	return gamefilter.New(gamefilter.Options{Mode: "strong", Protocol: "both", Executables: []string{}}, anyOwner{})
}

// listedDestination — адрес назначения пакета в списке. Фильтр WinDivert для
// длинных списков ловит склеенные диапазоны, поэтому точная проверка здесь.
func listedDestination(set *iplist.Set, data []byte) bool {
	d, err := packet.Dissect(data)
	if err != nil {
		return false
	}
	var dst []byte
	if h, ok := d.IPv4(data); ok {
		dst = h.Dst()
	} else if h, ok := d.IPv6(data); ok {
		dst = h.Dst()
	}
	a, ok := netip.AddrFromSlice(dst)
	return ok && set.Contains(a)
}

// startIPListDesync включает обход для адресов из своего списка на всех портах.
// Возвращает функцию остановки; nil — не включилось (не Windows или нет фильтра).
func startIPListDesync(ctx context.Context, set *iplist.Set, logger *slog.Logger) func() {
	if runtime.GOOS != "windows" || set.Len() == 0 {
		return nil
	}
	filter := ipListDesyncFilter(set)
	if filter == "" {
		return nil
	}
	handle, err := windivert.OpenPriority(filter, ipListDesyncPriority)
	if err != nil {
		logger.Warn("свой список IP: обход для игр и других портов не включился, работает только для HTTPS", "err", err)
		return nil
	}
	proc := newIPListProcessor()
	var sendMu sync.Mutex
	sink := sinkFunc(func(p capture.Packet) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return handle.Send(p)
	})
	ctx, cancel := context.WithCancel(ctx)
	var once sync.Once
	closeHandle := func() { once.Do(func() { _ = handle.Close() }) }
	stopWatch := context.AfterFunc(ctx, closeHandle)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pkt, err := handle.Recv()
			if err != nil {
				return
			}
			if listedDestination(set, pkt.Data) {
				proc.Before(pkt, sink)
			}
			if err := sink.Send(pkt); err != nil {
				proc.RecordSendError()
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		var last uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			s := proc.Stats()
			if s.Connections != last {
				logger.Info("свой список IP: обход на всех портах", "соединений", s.Connections, "udp", s.UDP, "tcp", s.TCP, "ложных_пакетов", s.Decoys, "ошибок", s.Errors)
				last = s.Connections
			}
		}
	}()
	logger.Info("свой список IP: обход для игр и программ на любых портах (UDP и TCP)")
	return func() {
		cancel()
		stopWatch()
		closeHandle()
		<-done
	}
}
