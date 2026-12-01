package albion

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/packet"
)

// ClientExecutables — имена процессов клиента Albion Online в Windows.
func ClientExecutables() []string {
	return []string{"Albion-Online.exe", "Albion-Online_BE.exe"}
}

const (
	// Сокет появляется в таблице Windows чуть позже первого пакета, поэтому
	// владелец потока перепроверяется, пока не истечёт ownerGrace.
	ownerGrace    = 3 * time.Second
	ownerRecheck  = 150 * time.Millisecond
	watchFlowCap  = 8192
	sampleBytes   = 96
	silentPackets = 3
	sizeSamples   = 12
)

// Flow — один удалённый адрес, с которым говорит клиент.
type Flow struct {
	Protocol string `json:"protocol"`
	Remote   string `json:"remote"`
	Region   string `json:"region,omitempty"`
	Out      int    `json:"out"`
	In       int    `json:"in"`
	OutBytes int    `json:"outBytes"`
	InBytes  int    `json:"inBytes"`
	// FirstOut и FirstIn — начало первого пакета в каждую сторону: по нему
	// видно, каким протоколом клиент на самом деле входит на сервер.
	FirstOut string `json:"firstOut,omitempty"`
	FirstIn  string `json:"firstIn,omitempty"`
	// OutSizes и InSizes — размеры первых пакетов: по ним отличается пинг
	// списка серверов от самого входа.
	OutSizes []int `json:"outSizes,omitempty"`
	InSizes  []int `json:"inSizes,omitempty"`
	// Verdict: answered — сервер отвечает, silent — клиент шлёт, ответа нет,
	// idle — пакетов слишком мало для вывода.
	Verdict string `json:"verdict"`
}

type flowKey struct {
	udp    bool
	local  uint16
	remote netip.AddrPort
}

type flowState struct {
	Flow
	first, checked time.Time
	owned, settled bool
}

// Watcher считает пакеты живого клиента по удалённым адресам.
type Watcher struct {
	mu      sync.Mutex
	owns    func(protocol string, port uint16) bool
	regions map[netip.Addr]string
	flows   map[flowKey]*flowState
	now     func() time.Time
}

// NewWatcher принимает проверку «локальный порт принадлежит клиенту» и адреса
// серверов входа по регионам.
func NewWatcher(owns func(protocol string, port uint16) bool, regions map[netip.Addr]string) *Watcher {
	return &Watcher{owns: owns, regions: regions, flows: map[flowKey]*flowState{}, now: time.Now}
}

// Add учитывает один перехваченный пакет, начиная с IP-заголовка.
func (w *Watcher) Add(data []byte, outbound bool) {
	d, err := packet.Dissect(data)
	if err != nil || d.Fragment {
		return
	}
	var srcIP, dstIP []byte
	if h, ok := d.IPv4(data); ok {
		srcIP, dstIP = h.Src(), h.Dst()
	} else if h, ok := d.IPv6(data); ok {
		srcIP, dstIP = h.Src(), h.Dst()
	} else {
		return
	}
	var srcPort, dstPort uint16
	udp := false
	if h, ok := d.UDP(data); ok {
		srcPort, dstPort, udp = h.SrcPort(), h.DstPort(), true
	} else if h, ok := d.TCP(data); ok {
		srcPort, dstPort = h.SrcPort(), h.DstPort()
	} else {
		return
	}
	local, remoteIP, remotePort := srcPort, dstIP, dstPort
	if !outbound {
		local, remoteIP, remotePort = dstPort, srcIP, srcPort
	}
	addr, ok := netip.AddrFromSlice(remoteIP)
	if !ok {
		return
	}
	addr = addr.Unmap()
	key := flowKey{udp, local, netip.AddrPortFrom(addr, remotePort)}
	protocol := "tcp"
	if udp {
		protocol = "udp"
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	f := w.flows[key]
	if f == nil {
		if len(w.flows) >= watchFlowCap {
			w.dropForeign()
			if len(w.flows) >= watchFlowCap {
				return
			}
		}
		region := w.regions[addr]
		if region == "" {
			region = RegionOf(addr)
		}
		f = &flowState{Flow: Flow{Protocol: protocol, Remote: key.remote.String(), Region: region}, first: now}
		w.flows[key] = f
	}
	if !f.settled && (f.checked.IsZero() || now.Sub(f.checked) >= ownerRecheck) {
		f.checked = now
		if w.owns(protocol, local) {
			f.owned, f.settled = true, true
		} else if now.Sub(f.first) >= ownerGrace {
			f.settled = true
		}
	}
	if f.settled && !f.owned {
		return
	}
	payload, _ := d.Payload(data)
	if outbound {
		f.Out++
		f.OutBytes += len(payload)
		if len(f.OutSizes) < sizeSamples {
			f.OutSizes = append(f.OutSizes, len(payload))
		}
		if f.FirstOut == "" && len(payload) > 0 {
			f.FirstOut = sample(payload)
		}
	} else {
		f.In++
		f.InBytes += len(payload)
		if len(f.InSizes) < sizeSamples {
			f.InSizes = append(f.InSizes, len(payload))
		}
		if f.FirstIn == "" && len(payload) > 0 {
			f.FirstIn = sample(payload)
		}
	}
}

func (w *Watcher) dropForeign() {
	for k, f := range w.flows {
		if f.settled && !f.owned {
			delete(w.flows, k)
		}
	}
}

func sample(payload []byte) string {
	if len(payload) > sampleBytes {
		payload = payload[:sampleBytes]
	}
	return hex.EncodeToString(payload)
}

// Flows возвращает потоки клиента: сначала серверы входа, затем по числу пакетов.
// Потоки одного удалённого адреса с разных локальных портов складываются.
func (w *Watcher) Flows() []Flow {
	w.mu.Lock()
	defer w.mu.Unlock()
	type remoteKey struct {
		udp    bool
		remote netip.AddrPort
	}
	merged := map[remoteKey]*Flow{}
	order := []remoteKey{}
	keys := make([]flowKey, 0, len(w.flows))
	for k, f := range w.flows {
		if f.owned {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return w.flows[keys[i]].first.Before(w.flows[keys[j]].first) })
	for _, k := range keys {
		f := w.flows[k]
		rk := remoteKey{k.udp, k.remote}
		m := merged[rk]
		if m == nil {
			c := f.Flow
			c.OutSizes, c.InSizes = slices.Clone(f.OutSizes), slices.Clone(f.InSizes)
			merged[rk] = &c
			order = append(order, rk)
			continue
		}
		m.Out, m.In, m.OutBytes, m.InBytes = m.Out+f.Out, m.In+f.In, m.OutBytes+f.OutBytes, m.InBytes+f.InBytes
		m.OutSizes = append(m.OutSizes, f.OutSizes[:min(len(f.OutSizes), sizeSamples-len(m.OutSizes))]...)
		m.InSizes = append(m.InSizes, f.InSizes[:min(len(f.InSizes), sizeSamples-len(m.InSizes))]...)
		if m.FirstOut == "" {
			m.FirstOut = f.FirstOut
		}
		if m.FirstIn == "" {
			m.FirstIn = f.FirstIn
		}
	}
	out := make([]Flow, 0, len(order))
	for _, rk := range order {
		f := *merged[rk]
		switch {
		case f.In > 0:
			f.Verdict = "answered"
		case f.Out >= silentPackets:
			f.Verdict = "silent"
		default:
			f.Verdict = "idle"
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Region != "") != (out[j].Region != "") {
			return out[i].Region != ""
		}
		return out[i].Out+out[i].In > out[j].Out+out[j].In
	})
	return out
}
