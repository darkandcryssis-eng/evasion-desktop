//go:build windows

package tcpredirect

import (
	"encoding/binary"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCP  = iphlpapi.NewProc("GetExtendedTcpTable")
	currentProcessPID   = uint32(os.Getpid())
)

// selfPortTracker prevents redirect loops by identifying TCP connections
// originated by our own process (direct fallback dials, dnsshield, probes).
type selfPortTracker struct {
	mu    sync.RWMutex
	ports map[uint16]int
}

func newSelfPortTracker() *selfPortTracker {
	return &selfPortTracker{ports: make(map[uint16]int, 32)}
}

func (s *selfPortTracker) Register(port uint16) {
	if s == nil || port == 0 {
		return
	}
	s.mu.Lock()
	s.ports[port]++
	s.mu.Unlock()
}

func (s *selfPortTracker) Unregister(port uint16) {
	if s == nil || port == 0 {
		return
	}
	s.mu.Lock()
	if n := s.ports[port]; n <= 1 {
		delete(s.ports, port)
	} else {
		s.ports[port] = n - 1
	}
	s.mu.Unlock()
}

// IsOwnPort reports whether localPort belongs to this process (either explicitly
// registered or owned by os.Getpid() in the Windows TCP table). Only called on
// SYN packets whose dstIP is already in the active reserve IP table.
func (s *selfPortTracker) IsOwnPort(localPort uint16, ipv6 bool) bool {
	if s != nil {
		s.mu.RLock()
		_, explicit := s.ports[localPort]
		s.mu.RUnlock()
		if explicit {
			return true
		}
	}
	return tcpPortOwnedByPID(localPort, ipv6, currentProcessPID)
}

// tcpPortOwnedByPID queries GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL = 5)
// to check whether any TCP socket bound to localPort is owned by wantPID.
func tcpPortOwnedByPID(localPort uint16, ipv6 bool, wantPID uint32) bool {
	const tcpTableOwnerPIDAll = 5
	family := uintptr(windows.AF_INET)
	rowSize := 24 // MIB_TCPROW_OWNER_PID: 6 * uint32
	portOff := 8
	pidOff := 20
	if ipv6 {
		family = windows.AF_INET6
		rowSize = 56 // MIB_TCP6ROW_OWNER_PID
		portOff = 20
		pidOff = 52
	}

	var size uint32
	r, _, _ := procGetExtendedTCP.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDAll, 0)
	if r != 0 && r != 122 {
		return false
	}
	for range 3 {
		if size < 4 || size > 4<<20 {
			return false
		}
		buf := make([]byte, size)
		r, _, _ = procGetExtendedTCP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDAll, 0)
		if r == 0 {
			n := int(binary.LittleEndian.Uint32(buf[:4]))
			off := 4
			for i := 0; i < n && off+rowSize <= len(buf); i++ {
				// dwLocalPort is stored in network byte order in the low 16 bits.
				p := binary.BigEndian.Uint16(buf[off+portOff : off+portOff+2])
				if p == localPort {
					pid := binary.LittleEndian.Uint32(buf[off+pidOff : off+pidOff+4])
					if pid == wantPID {
						return true
					}
				}
				off += rowSize
			}
			return false
		}
		if r != 122 {
			return false
		}
	}
	return false
}
