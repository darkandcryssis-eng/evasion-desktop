package intercept

import (
	"net/netip"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
)

func (e *Engine) rememberDesync(tmpl capture.Packet, sni string, selectedID, appliedID core.StrategyID, localPort uint16) {
	key, ok := desyncKeyForPacket(tmpl)
	if !ok {
		return
	}
	key.localPort = localPort
	e.rememberDesyncAt(key, sni, selectedID, appliedID, e.now())
}

func desyncKeyForPacket(tmpl capture.Packet) (desyncKey, bool) {
	d, err := packet.Dissect(tmpl.Data)
	if err != nil || d.Protocol != packet.ProtoTCP {
		return desyncKey{}, false
	}
	tcp, ok := d.TCP(tmpl.Data)
	if !ok {
		return desyncKey{}, false
	}
	var remote netip.Addr
	switch d.Version {
	case packet.Version4:
		ip, ok := d.IPv4(tmpl.Data)
		if !ok {
			return desyncKey{}, false
		}
		remote, ok = netip.AddrFromSlice(ip.Dst())
		if !ok {
			return desyncKey{}, false
		}
		remote = remote.Unmap()
	case packet.Version6:
		ip, ok := d.IPv6(tmpl.Data)
		if !ok {
			return desyncKey{}, false
		}
		remote, ok = netip.AddrFromSlice(ip.Dst())
		if !ok {
			return desyncKey{}, false
		}
	default:
		return desyncKey{}, false
	}
	return desyncKey{
		remote:    netip.AddrPortFrom(remote, tcp.DstPort()),
		localPort: tcp.SrcPort(),
	}, true
}

func (e *Engine) rememberDesyncAt(key desyncKey, sni string, selectedID, appliedID core.StrategyID, now time.Time) {
	if !key.remote.IsValid() || selectedID == "" || appliedID == "" {
		return
	}
	e.failureMu.Lock()
	defer e.failureMu.Unlock()
	if e.recentDesync == nil {
		e.recentDesync = make(map[desyncKey]desyncRecord)
	}
	e.pruneRecentDesync(now)
	if _, exists := e.recentDesync[key]; !exists && len(e.recentDesync) >= recentDesyncCapacity {
		var oldestKey desyncKey
		var oldest time.Time
		first := true
		for candidate, record := range e.recentDesync {
			if first || record.at.Before(oldest) {
				oldestKey, oldest, first = candidate, record.at, false
			}
		}
		delete(e.recentDesync, oldestKey)
	}
	e.recentDesync[key] = desyncRecord{sni: sni, selectedID: selectedID, strategyID: appliedID, at: now}
}

func (e *Engine) takeRecentDesyncForPacket(pkt capture.Packet) (desyncRecord, bool) {
	key, ok := desyncKeyForPacket(pkt)
	if !ok {
		return desyncRecord{}, false
	}
	return e.takeDesync(key, e.now(), recentDesyncWindow)
}

// takeDesync забирает запись о приёме, применённом к соединению key, если она
// не старше window. Более старая остаётся ждать признака зависания.
func (e *Engine) takeDesync(key desyncKey, now time.Time, window time.Duration) (desyncRecord, bool) {
	e.failureMu.Lock()
	defer e.failureMu.Unlock()
	e.pruneRecentDesync(now)
	record, ok := e.recentDesync[key]
	if !ok || now.Sub(record.at) > window {
		return desyncRecord{}, false
	}
	delete(e.recentDesync, key)
	return record, true
}

// DesyncSNI — имя и стратегия соединения с адресом remote и локальным портом
// localPort, если к нему недавно применялся десинк. Запись не забирается:
// по ней же движок потом засчитывает срыв (OnInboundRST).
func (e *Engine) DesyncSNI(remote netip.AddrPort, localPort uint16) (string, core.StrategyID, bool) {
	if e == nil || !remote.IsValid() {
		return "", "", false
	}
	key := desyncKey{remote: netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()), localPort: localPort}
	e.failureMu.Lock()
	defer e.failureMu.Unlock()
	record, ok := e.recentDesync[key]
	if !ok {
		return "", "", false
	}
	return record.sni, record.strategyID, true
}

// rememberPlain запоминает имя соединения вне радиуса: если оно зависнет после
// рукопожатия, приёмник OnStall узнает, какой это сайт. Без приёмника не
// делает ничего. Переполненная таблица сбрасывается целиком: записи нужны
// только первые секунды жизни соединения.
func (e *Engine) rememberPlain(pkt capture.Packet, sni string) {
	if e.onStall == nil || sni == "" {
		return
	}
	key, ok := desyncKeyForPacket(pkt)
	if !ok {
		return
	}
	e.failureMu.Lock()
	if e.plainFlows == nil || len(e.plainFlows) >= recentDesyncCapacity {
		e.plainFlows = make(map[desyncKey]string)
	}
	e.plainFlows[key] = sni
	e.failureMu.Unlock()
}

// observeStall сообщает провайдеру о зависании после рукопожатия на соединении,
// к которому недавно применялся приём.
func (e *Engine) observeStall(pkt capture.Packet) {
	if e.onStall != nil {
		if key, ok := desyncKeyForPacket(pkt); ok {
			e.failureMu.Lock()
			sni, plain := e.plainFlows[key]
			delete(e.plainFlows, key)
			e.failureMu.Unlock()
			if plain {
				e.onStall(sni, false)
				return
			}
		}
	}
	reporter, ok := e.prov.(FailureReporter)
	if !ok {
		return
	}
	key, ok := desyncKeyForPacket(pkt)
	if !ok {
		return
	}
	record, ok := e.takeDesync(key, e.now(), stallDesyncWindow)
	if !ok || e.ignored(key) {
		return
	}
	if e.onStall != nil {
		e.onStall(record.sni, true)
	}
	reporter.ReportFailure(record.sni, record.selectedID)
	if e.log != nil {
		e.log.Info("соединение зависло после рукопожатия, приём засчитан как сорванный", "sni", record.sni, "strategy", record.strategyID)
	}
}

// ignored — соединение открыла сама программа: его срыв не судит стратегию.
func (e *Engine) ignored(key desyncKey) bool {
	return e.ignoreFailure != nil && e.ignoreFailure(key.localPort)
}

// pruneRecentDesync выбрасывает устаревшие записи, не чаще раза в секунду:
// полный обход на каждом соединении был бы лишней работой на горячем пути.
func (e *Engine) pruneRecentDesync(now time.Time) {
	if !e.lastDesyncPrune.IsZero() && now.Sub(e.lastDesyncPrune) < time.Second && !now.Before(e.lastDesyncPrune) {
		return
	}
	e.lastDesyncPrune = now
	for key, record := range e.recentDesync {
		if now.Sub(record.at) > stallDesyncWindow {
			delete(e.recentDesync, key)
		}
	}
}

func (e *Engine) OnInboundSynAckMSS(remote netip.AddrPort, localPort uint16, mss uint16) {
	if e == nil || e.mss == nil {
		return
	}
	e.mss.ObserveInboundSYNACK(remote, localPort, mss)
}

func (e *Engine) pathSegmentLimit(pkt capture.Packet, localPort uint16) int {
	if e == nil || e.mss == nil {
		return safeSegment
	}
	d, err := packet.Dissect(pkt.Data)
	if err != nil {
		return safeSegment
	}
	dk, ok := desyncKeyForPacket(pkt)
	if !ok {
		return safeSegment
	}
	port := dk.localPort
	if port == 0 {
		port = localPort
	}
	return e.mss.EffectiveSegmentLimit(dk.remote, port, d.L4Len, safeSegment)
}

func (e *Engine) OnInboundRST(remote netip.AddrPort, localPort uint16) {
	if e == nil || !remote.IsValid() {
		return
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	key := desyncKey{remote: remote, localPort: localPort}
	now := time.Now()
	if e.now != nil {
		now = e.now()
	}
	record, ok := e.takeDesync(key, now, recentDesyncWindow)
	if !ok || e.ignored(key) {
		return
	}
	if reporter, ok := e.prov.(FailureReporter); ok {
		reporter.ReportFailure(record.sni, record.selectedID)
	}
	if e.log != nil {
		e.log.Debug("RST после десинка, ротация стратегии", "sni", record.sni, "strategy", record.strategyID)
	}
}
