package hops

import (
	"net/netip"
	"sync"
	"time"
)

// DefaultNames — общий кэш имён продуктового перехвата.
var DefaultNames = NewNames(defaultCapacity, 10*time.Minute)

type nameEntry struct {
	name string
	at   time.Time
	seq  uint64
	// shared — за время жизни записи на адрес пришли разные имена (CDN,
	// общий фронт). Такому адресу имя не приписывается: стратегия одного сайта
	// ушла бы на чужие соединения.
	shared bool
}

// Names — ограниченный по размеру и времени жизни кэш «IP → имя сервера»,
// заполняемый по SNI увиденных ClientHello. Нужен соединениям, у которых
// своего имени нет: ClientHello без SNI, ECH с внешним именем фронта.
type Names struct {
	mu       sync.Mutex
	entries  map[netip.Addr]nameEntry
	capacity int
	maxAge   time.Duration
	now      func() time.Time
	seq      uint64
}

// NewNames создаёт кэш не больше capacity адресов; запись живёт maxAge.
func NewNames(capacity int, maxAge time.Duration) *Names {
	if capacity < 1 {
		capacity = 1
	}
	return &Names{
		entries:  make(map[netip.Addr]nameEntry, capacity),
		capacity: capacity,
		maxAge:   maxAge,
		now:      time.Now,
	}
}

// Observe запоминает, что на addr ходили с именем name.
func (n *Names) Observe(addr netip.Addr, name string) {
	if n == nil || name == "" {
		return
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	now := n.now()
	n.seq++
	old, exists := n.entries[addr]
	if exists && now.Sub(old.at) <= n.maxAge {
		if old.name != name {
			old.shared = true
		}
		old.at, old.seq = now, n.seq
		n.entries[addr] = old
		return
	}
	if !exists && len(n.entries) >= n.capacity {
		n.evictLocked(now)
	}
	n.entries[addr] = nameEntry{name: name, at: now, seq: n.seq}
}

// Name возвращает имя, под которым addr видели, если оно однозначно и свежо.
func (n *Names) Name(addr netip.Addr) (string, bool) {
	if n == nil {
		return "", false
	}
	addr = addr.Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.entries[addr]
	if !ok || e.shared || n.now().Sub(e.at) > n.maxAge {
		return "", false
	}
	return e.name, true
}

// evictLocked освобождает место: сначала все просроченные записи, иначе
// самую давнюю.
func (n *Names) evictLocked(now time.Time) {
	var oldest netip.Addr
	oldestSeq := ^uint64(0)
	expired := false
	for addr, e := range n.entries {
		if now.Sub(e.at) > n.maxAge {
			delete(n.entries, addr)
			expired = true
			continue
		}
		if e.seq < oldestSeq {
			oldest, oldestSeq = addr, e.seq
		}
	}
	if !expired {
		delete(n.entries, oldest)
	}
}
