//go:build windows

package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"github.com/fitting-1c/evasion/internal/gamefilter"
	"golang.org/x/sys/windows"
)

var tgIPHelper = windows.NewLazySystemDLL("iphlpapi.dll")

const (
	tgOwnerCacheTTL     = 250 * time.Millisecond
	tgOwnerUnknownFloor = 50 * time.Millisecond
)

type windowsTelegramUDPOwner struct {
	mu         sync.Mutex
	last       time.Time
	snap       udpOwnerSnapshot
	refreshing bool
}

func newTelegramUDPOwner() telegramUDPOwner {
	return &windowsTelegramUDPOwner{}
}

type windowsDiscordUDPOwner struct{ *gamefilter.Owners }

func (o windowsDiscordUDPOwner) OwnsUDP(ip netip.Addr, port uint16) bool {
	if !ip.IsValid() || port == 0 || !o.Active() {
		return false
	}
	return o.OwnsCurrent("udp", port)
}

func newDiscordUDPOwner() telegramUDPOwner {
	return windowsDiscordUDPOwner{gamefilter.NewOwners(gamefilter.Options{
		Mode: "strong", Protocol: "udp", Executables: discordVoiceClients, System: true,
	})}
}

// OwnsUDP вызывается на горячем пути пакетов (в том числе для всего UDP, пока
// звонок Telegram идёт через WARP). Перечитывание таблиц процессов и сокетов
// стоит миллисекунды, поэтому синхронно оно делается только для порта, о
// котором снимок ещё ничего не знает. Устаревший снимок для известных портов
// обновляется в фоне, а пакет идёт дальше без ожидания — раньше игры
// (Dota 2, CS2) получали рывки задержки каждые 50 мс.
func (o *windowsTelegramUDPOwner) OwnsUDP(localIP netip.Addr, localPort uint16) bool {
	if !localIP.IsValid() || localPort == 0 {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	age := time.Since(o.last)
	owned := o.snap.Owns(localIP, localPort)
	known := o.snap.Known(localIP, localPort)
	switch {
	case o.last.IsZero() || (!known && age > tgOwnerUnknownFloor):
		o.refresh()
		owned = o.snap.Owns(localIP, localPort)
	case age > tgOwnerCacheTTL && !o.refreshing:
		o.refreshing = true
		go o.refreshAsync()
	}
	return owned
}

// TelegramUDPPorts — локальные UDP-порты Telegram для фильтра перехвата
// звонка. Устаревший снимок обновляется в фоне, чтобы не держать o.mu.
func (o *windowsTelegramUDPOwner) TelegramUDPPorts() []uint16 {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case o.last.IsZero():
		o.refresh()
	case time.Since(o.last) > tgOwnerCacheTTL && !o.refreshing:
		o.refreshing = true
		go o.refreshAsync()
	}
	return o.snap.Ports()
}

// refresh перечитывает снимок синхронно; вызывается под o.mu.
func (o *windowsTelegramUDPOwner) refresh() {
	o.last = time.Now()
	o.snap = buildTelegramUDPOwnerSnapshot()
}

func (o *windowsTelegramUDPOwner) refreshAsync() {
	started := time.Now()
	snap := buildTelegramUDPOwnerSnapshot()
	o.mu.Lock()
	// Синхронное обновление могло успеть раньше и принести более свежий снимок.
	if started.After(o.last) {
		o.snap, o.last = snap, started
	}
	o.refreshing = false
	o.mu.Unlock()
}

func buildTelegramUDPOwnerSnapshot() udpOwnerSnapshot {
	pids := telegramProcessPIDs()
	if len(pids) == 0 {
		return udpOwnerSnapshot{none: true}
	}
	tg := make(map[udpEndpoint]bool)
	other := make(map[udpEndpoint]bool)
	for _, ipv6 := range []bool{false, true} {
		for _, row := range readUDPOwnerTable(ipv6) {
			if row.port == 0 || !row.addr.IsValid() {
				continue
			}
			ep := udpEndpoint{addr: row.addr.Unmap(), port: row.port}
			if pids[row.pid] {
				tg[ep] = true
			} else {
				other[ep] = true
			}
		}
	}
	return udpOwnerSnapshot{tg: tg, other: other}
}

func telegramProcessPIDs() map[uint32]bool {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	out := make(map[uint32]bool)
	for err = windows.Process32First(h, &entry); err == nil; err = windows.Process32Next(h, &entry) {
		if entry.ProcessID > 4 && isTelegramProcessName(windows.UTF16ToString(entry.ExeFile[:])) {
			out[entry.ProcessID] = true
		}
	}
	return out
}

type udpOwnerRow struct {
	addr netip.Addr
	port uint16
	pid  uint32
}

func readUDPOwnerTable(ipv6 bool) []udpOwnerRow {
	proc := tgIPHelper.NewProc("GetExtendedUdpTable")
	family := uintptr(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}
	const udpTableOwnerPID = uintptr(1)
	var size uint32
	res, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, udpTableOwnerPID, 0)
	if res != 0 && res != 122 {
		return nil
	}
	for range 3 {
		if size < 4 || size > 4<<20 {
			return nil
		}
		buf := make([]byte, size)
		res, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, udpTableOwnerPID, 0)
		if res == 0 {
			return decodeUDPOwnerRows(buf[:min(int(size), len(buf))], ipv6)
		}
		if res != 122 {
			break
		}
	}
	return nil
}

func decodeUDPOwnerRows(data []byte, ipv6 bool) []udpOwnerRow {
	size, portOff, pidOff := 12, 4, 8
	if ipv6 {
		size, portOff, pidOff = 28, 20, 24
	}
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data))
	if count > (len(data)-4)/size {
		return nil
	}
	out := make([]udpOwnerRow, 0, count)
	for i := 0; i < count; i++ {
		row := data[4+i*size : 4+(i+1)*size]
		var addr netip.Addr
		if ipv6 {
			addr = netip.AddrFrom16([16]byte(row[0:16]))
		} else {
			addr = netip.AddrFrom4([4]byte(row[0:4]))
		}
		out = append(out, udpOwnerRow{
			addr: addr,
			port: binary.BigEndian.Uint16(row[portOff : portOff+2]),
			pid:  binary.LittleEndian.Uint32(row[pidOff : pidOff+4]),
		})
	}
	return out
}
