//go:build !windows

package tcpredirect

import "sync"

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

func (s *selfPortTracker) IsOwnPort(localPort uint16, _ bool) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	_, ok := s.ports[localPort]
	s.mu.RUnlock()
	return ok
}
