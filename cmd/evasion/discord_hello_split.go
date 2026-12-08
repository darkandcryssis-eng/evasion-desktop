package main

import (
	"log/slog"
	"sync"
	"time"
)

const (
	helloSplitStalls = 2                // обрывов узла подряд до смены способа
	helloSplitWindow = 10 * time.Minute // за какое время считаются обрывы
)

// helloSplit решает, каким узлам Discord локальный прокси шлёт ClientHello
// двумя записями TLS. Способ включается для узла после двух обрывов без ответа
// и выключается, если с ним узел оборвался ещё дважды: значит, дело не в нём.
type helloSplit struct {
	log *slog.Logger
	now func() time.Time

	mu    sync.Mutex
	hosts map[string]*helloSplitHost
}

type helloSplitHost struct {
	on     bool
	stalls []time.Time
}

func newHelloSplit(logger *slog.Logger) *helloSplit {
	return &helloSplit{log: logger, now: time.Now, hosts: map[string]*helloSplitHost{}}
}

func (h *helloSplit) enabled(host string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.hosts[host]
	return st != nil && st.on
}

func (h *helloSplit) stalled(host string) {
	now := h.now()
	h.mu.Lock()
	if len(h.hosts) >= 256 && h.hosts[host] == nil {
		clear(h.hosts)
	}
	st := h.hosts[host]
	if st == nil {
		st = &helloSplitHost{}
		h.hosts[host] = st
	}
	kept := st.stalls[:0]
	for _, at := range st.stalls {
		if now.Sub(at) < helloSplitWindow {
			kept = append(kept, at)
		}
	}
	st.stalls = append(kept, now)
	flipped := len(st.stalls) >= helloSplitStalls
	if flipped {
		st.on, st.stalls = !st.on, nil
	}
	on := st.on
	h.mu.Unlock()
	if flipped && h.log != nil {
		if on {
			h.log.Info("Discord: узел дважды не ответил, ClientHello к нему идёт двумя записями TLS", "узел", host)
		} else {
			h.log.Info("Discord: две записи TLS узлу не помогли, ClientHello снова идёт одной", "узел", host)
		}
	}
}
