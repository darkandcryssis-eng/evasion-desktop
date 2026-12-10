package main

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// telegramCallPrefixes lists official Telegram DC and call reflector IP ranges
// (IPv4 and IPv6). Kept self-contained here so voice desync does not depend on
// TCP strategy packages.
var telegramCallPrefixes = mustParseCallPrefixes([]string{
	"149.154.160.0/20",
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"91.105.192.0/23",
	"185.76.151.0/24",
	"95.161.64.0/20",
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/48",
	"2a0a:f280::/32",
})

func mustParseCallPrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic("telegram calls: invalid CIDR " + s + ": " + err.Error())
		}
		out = append(out, p.Masked())
	}
	return out
}

// isTelegramCallIP reports whether addr belongs to Telegram's official DC or
// call reflector IP ranges.
func isTelegramCallIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range telegramCallPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isTelegramReflectorPort reports whether port is in Telegram's well-known
// legacy non-TURN reflector UDP range (596-599).
func isTelegramReflectorPort(port uint16) bool {
	return port >= 596 && port <= 599
}

// isTelegramProcessName reports whether a Windows process name is a desktop
// Telegram client whose outbound P2P STUN/TURN sockets should receive call
// desync.
func isTelegramProcessName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "telegram.exe", "ayugram.exe", "unigram.exe", "kotatogram.exe", "64gram.exe":
		return true
	default:
		return false
	}
}

// telegramUDPOwner checks whether a local UDP (IP, port) endpoint belongs to a
// running Telegram desktop client.
type telegramUDPOwner interface {
	OwnsUDP(localIP netip.Addr, localPort uint16) bool
}

type udpEndpoint struct {
	addr netip.Addr
	port uint16
}

type udpOwnerSnapshot struct {
	tg    map[udpEndpoint]bool
	other map[udpEndpoint]bool
	// none — Telegram не запущен: ни один порт не может быть его, и
	// перечитывать таблицы ради незнакомого порта незачем.
	none bool
}

func (s udpOwnerSnapshot) Owns(localIP netip.Addr, localPort uint16) bool {
	if !localIP.IsValid() || localPort == 0 {
		return false
	}
	localIP = localIP.Unmap()
	if s.tg[udpEndpoint{addr: localIP, port: localPort}] {
		return true
	}
	if s.other[udpEndpoint{addr: localIP, port: localPort}] {
		return false
	}
	if localIP.Is4() {
		if s.tg[udpEndpoint{addr: netip.IPv4Unspecified(), port: localPort}] {
			return true
		}
		if s.other[udpEndpoint{addr: netip.IPv4Unspecified(), port: localPort}] {
			return false
		}
		return s.tg[udpEndpoint{addr: netip.IPv6Unspecified(), port: localPort}]
	}
	return s.tg[udpEndpoint{addr: netip.IPv6Unspecified(), port: localPort}]
}

// Ports — локальные UDP-порты Telegram в снимке.
func (s udpOwnerSnapshot) Ports() []uint16 {
	seen := make(map[uint16]bool, len(s.tg))
	ports := make([]uint16, 0, len(s.tg))
	for ep, ok := range s.tg {
		if ok && ep.port != 0 && !seen[ep.port] {
			seen[ep.port] = true
			ports = append(ports, ep.port)
		}
	}
	return ports
}

// Known сообщает, есть ли локальный адрес в снимке вообще — за Telegram или за
// другим процессом. Порт, уже известный как чужой (игра, браузер), не требует
// срочно перечитывать таблицу процессов на каждом пакете.
func (s udpOwnerSnapshot) Known(localIP netip.Addr, localPort uint16) bool {
	if !localIP.IsValid() || localPort == 0 {
		return false
	}
	if s.none {
		return true
	}
	localIP = localIP.Unmap()
	for _, addr := range []netip.Addr{localIP, netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		ep := udpEndpoint{addr: addr, port: localPort}
		if s.tg[ep] || s.other[ep] {
			return true
		}
	}
	return false
}

// telegramFlowKey identifies an outbound UDP 5-tuple for bounded legacy
// reflector desync and Telegram call strategy tracking.
type telegramFlowKey struct {
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
}

const (
	telegramReflectorBurst = 3
	telegramReflectorTTL   = 30 * time.Second
	telegramReflectorCap   = 256
)

type telegramFlowState struct {
	count int
	last  time.Time
}

// telegramReflectorTracker limits UDP desync on legacy Telegram reflector
// flows (ports 596-599) to the first telegramReflectorBurst outbound packets
// per 5-tuple, re-arming after telegramReflectorTTL of inactivity.
type telegramReflectorTracker struct {
	mu    sync.Mutex
	flows map[telegramFlowKey]telegramFlowState
	now   func() time.Time
}

func newTelegramReflectorTracker() *telegramReflectorTracker {
	return &telegramReflectorTracker{
		flows: make(map[telegramFlowKey]telegramFlowState),
		now:   time.Now,
	}
}

func (t *telegramReflectorTracker) evictLocked(now time.Time) {
	if len(t.flows) < telegramReflectorCap {
		return
	}
	for k, v := range t.flows {
		if now.Sub(v.last) > telegramReflectorTTL {
			delete(t.flows, k)
		}
	}
	if len(t.flows) >= telegramReflectorCap {
		var oldestKey telegramFlowKey
		var oldestTime time.Time
		for k, v := range t.flows {
			if oldestTime.IsZero() || v.last.Before(oldestTime) {
				oldestKey, oldestTime = k, v.last
			}
		}
		delete(t.flows, oldestKey)
	}
}

// MarkHandled records that a 5-tuple already received STUN/TURN desync so
// subsequent non-STUN TURN ChannelData/media frames on reflector ports 596-599
// do not trigger legacy reflector decoys.
func (t *telegramReflectorTracker) MarkHandled(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) {
	if t == nil || !dstIP.IsValid() {
		return
	}
	key := telegramFlowKey{srcIP: srcIP.Unmap(), srcPort: srcPort, dstIP: dstIP.Unmap(), dstPort: dstPort}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.flows[key]; !ok {
		t.evictLocked(now)
	}
	t.flows[key] = telegramFlowState{count: telegramReflectorBurst, last: now}
}

func (t *telegramReflectorTracker) Allow(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) bool {
	if t == nil || !dstIP.IsValid() {
		return false
	}
	key := telegramFlowKey{srcIP: srcIP.Unmap(), srcPort: srcPort, dstIP: dstIP.Unmap(), dstPort: dstPort}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.flows[key]
	if ok && now.Sub(st.last) > telegramReflectorTTL {
		st = telegramFlowState{}
		ok = false
	}
	if !ok {
		t.evictLocked(now)
	}
	st.last = now
	if st.count >= telegramReflectorBurst {
		t.flows[key] = st
		return false
	}
	st.count++
	t.flows[key] = st
	return true
}
