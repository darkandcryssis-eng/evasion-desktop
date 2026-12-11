//go:build darwin

package windivert

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// inboundTCPBPFProgram — минимальный ядерный BPF-фильтр Ethernet:
// пропускает в userspace ТОЛЬКО входящие IPv4 TCP (EtherType 0x0800, proto 6)
// и IPv6 TCP (EtherType 0x86dd, NextHeader 6); весь UDP/ARP/ICMP режется в ядре.
var inboundTCPBPFProgram = []syscall.BpfInsn{
	// [0] Загрузить EtherType (offset 12, halfword)
	{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: 12},
	// [1] Если 0x0800 (IPv4) -> [2], иначе -> [4]
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 2, K: 0x0800},
	// [2] Загрузить IPv4 Protocol (offset 14+9 = 23, byte)
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 23},
	// [3] Если TCP (6) -> [7] (accept), иначе -> [8] (drop)
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 3, Jf: 4, K: 6},
	// [4] Если 0x86dd (IPv6) -> [5], иначе -> [8] (drop)
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 3, K: 0x86dd},
	// [5] Загрузить IPv6 NextHeader (offset 14+6 = 20, byte)
	{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 20},
	// [6] Если TCP (6) -> [7] (accept), иначе -> [8] (drop)
	{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: 6},
	// [7] Принять до 256 байт заголовков (достаточно для SYN-ACK/RST/TTL/MSS/TCP)
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
	// [8] Отбросить
	{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
}

func openInboundBPFObserver(filter string) (*Handle, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("windivert: наблюдение на macOS требует прав администратора")
	}
	f, err := ParseFilter(filter)
	if err != nil {
		return nil, err
	}
	iface, _ := defaultRoute()
	if iface == "" {
		iface, _ = defaultRoute6()
	}
	if iface == "" {
		return nil, ErrNoEthernet
	}

	fd := -1
	for i := 0; i < 256; i++ {
		fd, err = unix.Open("/dev/bpf"+strconv.Itoa(i), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil || !errors.Is(err, unix.EBUSY) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("windivert: inbound bpf: %w", err)
	}
	fail := func(err error) (*Handle, error) {
		_ = unix.Close(fd)
		return nil, err
	}

	// Буфер чтения 64 KiB + немедленная доставка (BIOCIMMEDIATE) + только входящие (BIOCSSEESENT=0).
	bufLen := 64 << 10
	if _, err := syscall.SetBpfBuflen(fd, bufLen); err != nil {
		bufLen, err = syscall.BpfBuflen(fd)
		if err != nil || bufLen < 4096 {
			return fail(fmt.Errorf("windivert: inbound bpf buflen: %w", err))
		}
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		return fail(fmt.Errorf("windivert: inbound bpf %s: %w", iface, err))
	}
	if dlt, err := syscall.BpfDatalink(fd); err != nil || dlt != unix.DLT_EN10MB {
		return fail(ErrNoEthernet)
	}
	if err := syscall.SetBpfImmediate(fd, 1); err != nil {
		return fail(fmt.Errorf("windivert: inbound bpf immediate: %w", err))
	}
	// BIOCSSEESENT=0: пропускать исходящие кадры, читать только входящие.
	var seeSent uint32
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.BIOCSSEESENT), uintptr(unsafe.Pointer(&seeSent)))
	if errno != 0 {
		return fail(fmt.Errorf("windivert: inbound bpf BIOCSSEESENT: %w", errno))
	}
	if err := syscall.SetBpf(fd, inboundTCPBPFProgram); err != nil {
		return fail(fmt.Errorf("windivert: inbound bpf filter: %w", err))
	}

	actualBufLen, err := syscall.BpfBuflen(fd)
	if err != nil || actualBufLen < 4096 {
		actualBufLen = bufLen
	}

	h := &Handle{
		filter:  f,
		queue:   make(chan []byte, queueLen),
		done:    make(chan struct{}),
		inbound: true,
		bpfFD:   fd,
		obsDone: make(chan struct{}),
	}
	go h.readInboundBPF(fd, actualBufLen)
	return h, nil
}

func (h *Handle) readInboundBPF(fd, bufLen int) {
	defer close(h.obsDone)
	raw := make([]byte, bufLen)
	for !h.stopped.Load() {
		n, err := unix.Read(fd, raw)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		// Разбор серии записей struct bpf_hdr (Darwin: 18 байт, выравнивание 4 байта).
		for off := 0; off+18 <= n; {
			capLen := int(binary.LittleEndian.Uint32(raw[off+8 : off+12]))
			hdrLen := int(binary.LittleEndian.Uint16(raw[off+16 : off+18]))
			pktStart := off + hdrLen
			pktEnd := pktStart + capLen
			if hdrLen < 18 || pktEnd > n {
				break
			}
			// Срезаем 14-байтный Ethernet-заголовок, оставляя чистый IPv4/IPv6 пакет.
			if capLen > 14+20 {
				ipPkt := raw[pktStart+14 : pktEnd]
				if h.filter.Match(ipPkt, false) {
					bp := bufPool.Get().(*[]byte)
					cp := append((*bp)[:0], ipPkt...)
					select {
					case h.queue <- cp:
					default:
						bufPool.Put(bp)
					}
				}
			}
			step := (hdrLen + capLen + 3) &^ 3
			if step <= 0 {
				break
			}
			off += step
		}
	}
}
