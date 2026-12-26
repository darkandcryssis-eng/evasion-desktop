//go:build windows

package gamefilter

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Owners struct {
	mu        sync.Mutex
	options   Options
	last      time.Time
	ports     map[string]owner
	targets   []string
	lastError string
	processes []ProcessState
	active    bool
	kept      map[uint32]keptProcess
	changed   chan struct{}
	// refreshing — идёт фоновое обновление снимка.
	refreshing bool
}

// A PID alone can be reused by another program, so a kept helper is recognised
// by its image path and creation time as well.
type keptProcess struct {
	image   string
	created int64
}

const ownersCacheTTL = 100 * time.Millisecond

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")

func NewOwners(o Options) *Owners {
	return &Owners{options: o, ports: map[string]owner{}, changed: make(chan struct{}, 1)}
}

// Owns вызывается на каждом пакете перехвата. Синхронно снимок читается
// только в первый раз, дальше он обновляется в фоне: обход процессов стоит
// миллисекунды, и раньше голос Discord и игры ждали его раз в 100 мс.
func (o *Owners) Owns(protocol string, port uint16) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last.IsZero() {
		o.refresh()
	} else {
		o.kickLocked(ownersCacheTTL)
	}
	v := o.ports[ownerKey(protocol, port)]
	return v.selected && !v.ambiguous
}
func (o *Owners) Status() ([]string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.last) > 250*time.Millisecond {
		o.refresh()
	}
	return append([]string{}, o.targets...), o.lastError
}

func table(protocol string, ipv6 bool) ([]socketRow, error) {
	name, class := "GetExtendedUdpTable", uintptr(1)
	if protocol == "tcp" {
		name, class = "GetExtendedTcpTable", 5
	}
	proc := ipHelper.NewProc(name)
	family := uintptr(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}
	var size uint32
	result, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
	if result == 50 {
		return nil, nil
	}
	if result != 0 && result != 122 {
		return nil, errors.New("socket table unavailable")
	}
	for range 3 {
		if size < 4 || size > 4<<20 {
			return nil, errors.New("socket table too large")
		}
		buf := make([]byte, size)
		result, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if result == 0 {
			return decodeRows(buf[:min(int(size), len(buf))], protocol, ipv6)
		}
		if result != 122 {
			break
		}
	}
	return nil, errors.New("socket table unavailable")
}

type processInfo struct {
	pid, parent uint32
	name        string
}

func processList() ([]processInfo, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	out := []processInfo{}
	for err = windows.Process32First(h, &entry); err == nil; err = windows.Process32Next(h, &entry) {
		out = append(out, processInfo{entry.ProcessID, entry.ParentProcessID, windows.UTF16ToString(entry.ExeFile[:])})
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return nil, err
	}
	return out, nil
}
func processImage(pid uint32) string {
	image, _ := processIdentity(pid)
	return image
}
func processIdentity(pid uint32) (string, int64) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", 0
	}
	defer windows.CloseHandle(h)
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if windows.QueryFullProcessImageName(h, 0, &buffer[0], &size) != nil {
		return "", 0
	}
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return "", 0
	}
	return windows.UTF16ToString(buffer[:size]), created.Nanoseconds()
}
func (o *Owners) refresh() {
	o.last = time.Now()
	o.apply(computeOwners(o.options, o.kept))
}

// refreshAsync перечитывает процессы и сокеты без o.mu: пакеты, которые
// ждут Owns, не стоят, пока идёт обход процессов.
func (o *Owners) refreshAsync() {
	o.mu.Lock()
	options, kept := o.options, o.kept
	o.mu.Unlock()
	started := time.Now()
	s := computeOwners(options, kept)
	o.mu.Lock()
	if started.After(o.last) {
		o.last = started
		o.apply(s)
	}
	o.refreshing = false
	o.mu.Unlock()
}

// kickLocked запускает фоновое обновление, если снимок старше age.
func (o *Owners) kickLocked(age time.Duration) {
	if !o.refreshing && time.Since(o.last) > age {
		o.refreshing = true
		go o.refreshAsync()
	}
}

type ownersState struct {
	ports     map[string]owner
	targets   []string
	lastError string
	processes []ProcessState
	active    bool
	kept      map[uint32]keptProcess
}

func (o *Owners) apply(s ownersState) {
	o.ports, o.targets, o.lastError, o.processes, o.active, o.kept = s.ports, s.targets, s.lastError, s.processes, s.active, s.kept
}

// computeOwners читает только options и kept, поэтому работает без o.mu.
func computeOwners(options Options, kept map[uint32]keptProcess) ownersState {
	o := ownersState{processes: []ProcessState{}, kept: kept}
	processes, err := processList()
	if err != nil {
		o.ports = map[string]owner{}
		o.targets = nil
		o.lastError = "не удалось определить игровые процессы"
		return o
	}
	selected := map[uint32]string{}
	images := map[uint32]string{}
	direct := map[uint32]bool{}
	identities := map[uint32]keptProcess{}
	for _, p := range processes {
		if p.pid <= 4 || options.protected(p.name) {
			continue
		}
		candidate := false
		for _, path := range options.Executables {
			if strings.EqualFold(filepath.Base(path), p.name) {
				candidate = true
			}
		}
		if !candidate {
			continue
		}
		image := processImage(p.pid)
		if !strings.EqualFold(filepath.Base(image), p.name) {
			continue
		}
		images[p.pid] = image
		if target := options.Match(image); target != "" {
			selected[p.pid] = target
			direct[p.pid] = true
		}
	}
	// A game stays covered after the launcher that started it has exited.
	for _, p := range processes {
		k, ok := kept[p.pid]
		// A system set covers only the processes it names.
		if options.System || !ok || selected[p.pid] != "" || options.protected(p.name) {
			continue
		}
		if image, created := processIdentity(p.pid); created != 0 && created == k.created && strings.EqualFold(image, k.image) {
			images[p.pid] = image
			identities[p.pid] = k
			selected[p.pid] = "custom"
		}
	}
	// Launchers start the game as a child process. Descendants of an added
	// executable are covered too, except browsers and Windows processes.
	for range 8 {
		changed := false
		for _, p := range processes {
			if options.System || selected[p.pid] != "" || p.parent == p.pid || selected[p.parent] == "" || options.protected(p.name) {
				continue
			}
			image := images[p.pid]
			if image == "" {
				image = processImage(p.pid)
				images[p.pid] = image
			}
			if image == "" || !strings.EqualFold(filepath.Base(image), p.name) || strings.Contains(strings.ToLower(image), "\\windows\\") {
				continue
			}
			selected[p.pid] = selected[p.parent]
			changed = true
		}
		if !changed {
			break
		}
	}
	o.kept = map[uint32]keptProcess{}
	for pid := range selected {
		if direct[pid] {
			continue
		}
		k, ok := identities[pid]
		if !ok {
			k.image, k.created = processIdentity(pid)
		}
		if k.created != 0 {
			o.kept[pid] = k
		}
	}
	o.processes = summarizeProcesses(selected, direct)
	o.active = len(selected) > 0
	if len(selected) == 0 {
		o.ports = map[string]owner{}
		o.targets = []string{}
		return o
	}
	rows, err := readSocketTables(options, table)
	if err != nil {
		o.lastError = "не удалось прочитать игровые подключения"
		o.ports = map[string]owner{}
		o.targets = nil
		return o
	}
	o.ports = resolveRows(rows, selected)
	seen := map[string]bool{}
	o.targets = []string{}
	for _, label := range selected {
		if !seen[label] {
			seen[label] = true
			o.targets = append(o.targets, label)
		}
	}
	return o
}

func readSocketTables(options Options, read func(string, bool) ([]socketRow, error)) ([]socketRow, error) {
	var rows []socketRow
	for _, protocol := range []string{"tcp", "udp"} {
		if (protocol == "tcp" && !options.TCP()) || (protocol == "udp" && !options.UDP()) {
			continue
		}
		for _, ipv6 := range []bool{false, true} {
			r, err := read(protocol, ipv6)
			if err != nil {
				return nil, err
			}
			rows = append(rows, r...)
		}
	}
	return rows, nil
}

// Capture is the WinDivert filter for the sockets of the selected applications.
func (o *Owners) Capture() Capture {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.last) > 100*time.Millisecond {
		o.refresh()
	}
	return buildCapture(o.ports, o.options.TCP(), o.options.UDP())
}
func (o *Owners) Filter() string { return o.Capture().Filter }

func (o *Owners) UDPPorts() []uint16 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last.IsZero() || time.Since(o.last) > ownersCacheTTL {
		o.refresh()
	}
	var ports []uint16
	for key, v := range o.ports {
		if port, ok := strings.CutPrefix(key, "udp:"); ok && v.selected && !v.ambiguous {
			n, err := strconv.ParseUint(port, 10, 16)
			if err == nil && n != 0 {
				ports = append(ports, uint16(n))
			}
		}
	}
	return ports
}

// Active reports whether any selected application is running.
func (o *Owners) Active() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.last) > 250*time.Millisecond {
		o.refresh()
	}
	return o.active
}

// Identity correlates reconnects of the same process to the same endpoint.
func (o *Owners) Identity(protocol string, port uint16) uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.last) > 100*time.Millisecond {
		o.refresh()
	}
	v := o.ports[ownerKey(protocol, port)]
	if !v.selected || v.ambiguous {
		return 0
	}
	return v.pid
}

func (o *Owners) Processes() []ProcessState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]ProcessState{}, o.processes...)
}

// A just-created socket can be newer than the periodic table snapshot, so a
// port the snapshot does not know is looked up again. A known port is answered
// from the snapshot, which is refreshed in the background: other applications'
// traffic must not wait for a table read.
func (o *Owners) OwnsCurrent(protocol string, port uint16) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := ownerKey(protocol, port)
	v, known := o.ports[key]
	if known {
		o.kickLocked(ownersCacheTTL)
	} else {
		o.refresh()
		v = o.ports[key]
		if v.selected && !v.ambiguous && !known {
			select {
			case o.changed <- struct{}{}:
			default:
			}
		}
	}
	return v.selected && !v.ambiguous
}

// Changed fires when a new socket of a selected application is first seen, so
// the capture filter can include it before the server replies.
func (o *Owners) Changed() <-chan struct{} { return o.changed }

// RunningImages returns the full paths of running processes with the given
// executable names, so a game can be selected without asking for its folder.
func RunningImages(names ...string) []string { return runningImages(false, names) }

// SystemImages — то же для процессов, которые выбирает сам Evasion: имя может
// быть защищённым.
func SystemImages(names ...string) []string { return runningImages(true, names) }

func runningImages(system bool, names []string) []string {
	processes, err := processList()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, p := range processes {
		for _, name := range names {
			if !strings.EqualFold(p.name, name) || (!system && Protected(p.name)) {
				continue
			}
			image := processImage(p.pid)
			if key := strings.ToLower(image); image != "" && strings.EqualFold(filepath.Base(image), p.name) && !seen[key] {
				seen[key] = true
				out = append(out, image)
			}
		}
	}
	return out
}
