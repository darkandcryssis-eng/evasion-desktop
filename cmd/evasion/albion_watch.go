package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/enginelock"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/gameproxy"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const albionWatchFilter = "not loopback and not impostor and (udp or tcp)"

// albionWatchCommand смотрит, куда ходит запущенный клиент Albion Online и
// отвечают ли ему серверы. Пакеты только копируются, игре это не мешает.
func albionWatchCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("albion-watch", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	duration := fs.Duration("time", 2*time.Minute, "сколько наблюдать; Ctrl-C завершает раньше")
	desync := fs.String("desync", "off", "включить на время наблюдения UDP-десинк игрового фильтра: off|gentle|balanced|strong")
	warp := fs.Bool("warp", false, "вести недоступные регионы через туннель WARP на время наблюдения")
	var exes gameTargets
	fs.Var(&exes, "exe", "полный путь к exe клиента, если он не найден сам; можно повторять")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *warp && *desync != "off" {
		return errors.New("--warp и --desync проверяются по отдельности")
	}
	if ok, checked := elevated(); checked && !ok {
		return errors.New("нужны права администратора: запустите cmd от имени администратора")
	}

	fmt.Fprintln(os.Stderr, "Запустите Albion Online и войдите в нужный регион. Жду клиент…")
	images := []string(exes)
	for len(images) == 0 {
		if images = gamefilter.RunningImages(albion.ClientExecutables()...); len(images) > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return errors.New("клиент Albion Online не найден: запустите игру или укажите --exe")
		case <-time.After(time.Second):
		}
	}
	// Каждая находка получает свой Owners и остаётся до конца наблюдения:
	// он помнит потомков лаунчера, который уже завершился.
	var owners atomic.Pointer[[]*gamefilter.Owners]
	owners.Store(&[]*gamefilter.Owners{})
	selectClients := func(list []string) error {
		o := gamefilter.Options{Mode: "auto", Protocol: "both", Executables: list}
		if err := o.Validate(); err != nil {
			return err
		}
		next := append(append([]*gamefilter.Owners{}, *owners.Load()...), gamefilter.NewOwners(o))
		owners.Store(&next)
		return nil
	}
	if err := selectClients(images); err != nil {
		return err
	}

	handle, err := windivert.Observe(albionWatchFilter)
	if err != nil {
		return err
	}
	var once sync.Once
	closeHandle := func() { once.Do(func() { _ = handle.Close() }) }
	defer closeHandle()
	watchCtx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()
	defer context.AfterFunc(watchCtx, closeHandle)()

	owns := func(protocol string, port uint16) bool {
		return slices.ContainsFunc(*owners.Load(), func(o *gamefilter.Owners) bool { return o.Owns(protocol, port) })
	}
	watcher := albion.NewWatcher(owns, albionRegionAddrs(ctx))

	// Ответ из туннеля канал отдаёт клиенту инъекцией. Дойдёт ли её копия до
	// наблюдателя, зависит от драйвера, поэтому такие ответы учитываются один
	// раз: в канале, а копия пропускается.
	injected := &albionInjected{}
	if *warp {
		o := gamefilter.Options{Mode: "strong", Protocol: "udp", Executables: albionDesyncTargets(images)}
		if err := o.Validate(); err != nil {
			return err
		}
		// Тот же замок, что у постоянного маршрута: два туннеля с одним ключом
		// WARP отбирали бы сессию друг у друга и рвали игру.
		lock, err := enginelock.Acquire(enginelock.Options{Path: filepath.Join(defaultStateDir, albionRouteLock), Filter: "albion-route"})
		if err != nil {
			return fmt.Errorf("маршрут Albion уже работает (обход или albion-route), --warp с ним не совместим: %w", err)
		}
		defer lock.Release()
		fmt.Fprintln(os.Stderr, "Поднимаю туннель WARP…")
		tn, err := openAlbionWARP(watchCtx, defaultStateDir, newLogger(os.Stderr, false))
		if err != nil {
			return fmt.Errorf("WARP недоступен: %w", err)
		}
		defer tn.Close()
		bridge, err := gameproxy.Start(watchCtx, gameproxy.Options{
			UDP: true, Owner: gamefilter.NewOwners(o), Route: albionTunneled, ListenUDP: tn.ListenUDP, Filter: albionRouteFilter(),
			Observe: func(p capture.Packet) {
				addr, _ := p.Reinject.(windivert.Address)
				if !addr.Outbound() {
					injected.mark(p.Data)
				}
				watcher.Add(p.Data, addr.Outbound())
			},
		})
		if err != nil {
			return err
		}
		defer bridge.Close()
		fmt.Fprintln(os.Stderr, "Туннель готов: Europe и Asia идут через WARP, Americas напрямую.")
	}

	var filterDone chan error
	if *desync != "off" {
		o := gamefilter.Options{Mode: *desync, Protocol: "udp", Executables: albionDesyncTargets(images)}
		if err := o.Validate(); err != nil {
			return err
		}
		filterDone = make(chan error, 1)
		go func() {
			err := runGamesOnly(watchCtx, o, false, newLogger(os.Stderr, false), false)
			if err != nil {
				closeHandle()
			}
			filterDone <- err
		}()
	}

	// Загрузчик BattlEye стартует раньше самой игры, поэтому список процессов
	// клиента пополняется всё время наблюдения.
	var clientsMu sync.Mutex
	if len(exes) == 0 {
		go func() {
			for {
				select {
				case <-watchCtx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
				clientsMu.Lock()
				merged := mergeImages(images, gamefilter.RunningImages(albion.ClientExecutables()...))
				if len(merged) > len(images) && selectClients(merged[len(images):]) == nil {
					fmt.Fprintln(os.Stderr, "Найден процесс клиента:", merged[len(merged)-1])
					images = merged
				}
				clientsMu.Unlock()
			}
		}()
	}
	fmt.Fprintf(os.Stderr, "Клиент найден, наблюдаю %s. Ctrl-C — закончить и показать итог.\n", *duration)
	for {
		pkt, err := handle.Recv()
		if err != nil {
			break
		}
		addr, _ := pkt.Reinject.(windivert.Address)
		if !addr.Outbound() && injected.seen(pkt.Data) {
			continue
		}
		watcher.Add(pkt.Data, addr.Outbound())
	}
	if filterDone != nil {
		stopped := watchCtx.Err() != nil
		cancel()
		if err := <-filterDone; err != nil {
			return fmt.Errorf("десинк не включился: %w", err)
		}
		if !stopped {
			return errors.New("наблюдение остановилось: проверьте драйвер WinDivert и повторите запуск")
		}
	}
	if watchCtx.Err() == nil {
		return errors.New("наблюдение остановилось: проверьте драйвер WinDivert и повторите запуск")
	}

	flows := watcher.Flows()
	clientsMu.Lock()
	defer clientsMu.Unlock()
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(struct {
			At      string        `json:"at"`
			Clients []string      `json:"clients"`
			Flows   []albion.Flow `json:"flows"`
		}{time.Now().UTC().Format(time.RFC3339), images, flows})
	}
	printAlbionWatch(os.Stdout, flows)
	return nil
}

// albionDesyncTargets добавляет к найденным процессам оба exe клиента из той же
// папки: игра стартует позже загрузчика BattlEye, а фильтру нужен полный список сразу.
func albionDesyncTargets(images []string) []string {
	out := append([]string{}, images...)
	for _, image := range images {
		for _, name := range albion.ClientExecutables() {
			out = mergeImages(out, []string{filepath.Join(filepath.Dir(image), name)})
		}
	}
	return out
}

func mergeImages(known, found []string) []string {
	out := append([]string{}, known...)
	for _, image := range found {
		if !slices.ContainsFunc(out, func(k string) bool { return strings.EqualFold(k, image) }) {
			out = append(out, image)
		}
	}
	return out
}

// albionRegionAddrs сопоставляет адреса серверов входа с регионами.
func albionRegionAddrs(ctx context.Context) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, r := range albion.Regions() {
		if a, err := netip.ParseAddr(r.KnownIP); err == nil {
			out[a] = r.ID
		}
		lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, _ := net.DefaultResolver.LookupNetIP(lookup, "ip", r.LoginHost)
		cancel()
		for _, a := range ips {
			out[a.Unmap()] = r.ID
		}
	}
	return out
}

func printAlbionWatch(w io.Writer, flows []albion.Flow) {
	if len(flows) == 0 {
		fmt.Fprintln(w, "Клиент не отправил ни одного пакета: войдите в игру во время наблюдения.")
		return
	}
	verdicts := map[string]string{"answered": "отвечает", "silent": "МОЛЧИТ", "idle": "мало пакетов"}
	fmt.Fprintf(w, "%-4s %-28s %-9s %8s %8s  %s\n", "", "адрес", "регион", "отправл.", "получ.", "итог")
	for _, f := range flows {
		region := f.Region
		if region == "" {
			region = "-"
		}
		fmt.Fprintf(w, "%-4s %-28s %-9s %8d %8d  %s\n", f.Protocol, f.Remote, region, f.Out, f.In, verdicts[f.Verdict])
	}
}

// albionInjected помнит ответы, которые канал уже учёл перед инъекцией.
type albionInjected struct {
	mu   sync.Mutex
	sums map[[sha256.Size]byte]int
}

func (a *albionInjected) mark(data []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sums == nil || len(a.sums) > 4096 {
		a.sums = map[[sha256.Size]byte]int{}
	}
	a.sums[sha256.Sum256(data)]++
}

// seen сообщает, что пакет уже учтён, и снимает одну отметку.
func (a *albionInjected) seen(data []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	sum := sha256.Sum256(data)
	if a.sums[sum] == 0 {
		return false
	}
	if a.sums[sum]--; a.sums[sum] == 0 {
		delete(a.sums, sum)
	}
	return true
}
