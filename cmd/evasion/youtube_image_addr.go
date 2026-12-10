package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/hosts"
)

// Адрес превью YouTube.
//
// Бывает, что на адресе, который DNS отдаёт для i.ytimg.com, провайдер гасит
// соединение при любом приёме, хотя сам YouTube открывается. Превью отдают те
// же серверы Google, что и сайт, поэтому узел превью закрепляется в hosts за
// адресом, с которого картинка действительно скачалась. Блок снимается при
// остановке обхода.
const (
	youtubeImageHost             = "i.ytimg.com"
	youtubeImageBlockID          = "youtube-image"
	youtubeImageURL              = "https://i.ytimg.com/vi/M7lc1UVf-VE/maxresdefault.jpg"
	youtubeImageFallbackURL      = "https://i.ytimg.com/vi/M7lc1UVf-VE/sddefault.jpg"
	youtubeImageFallbackMinBytes = 32 << 10
	// youtubeImageParallel — сколько адресов превью проверяется одновременно.
	youtubeImageParallel = 8
)

// youtubeImageSources — узлы, чьи адреса пробуются для превью: сначала свои,
// затем адреса сайта, который в этой сети уже открывается.
var youtubeImageSources = []string{youtubeImageHost, "www.youtube.com", "youtube.com", "m.youtube.com", "www.google.com"}

type youtubePinKey struct{}

// youtubePinned возвращает адрес, на который проба обязана идти вместо DNS.
func youtubePinned(ctx context.Context, address string) string {
	ip, _ := ctx.Value(youtubePinKey{}).(string)
	if ip == "" {
		return address
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return net.JoinHostPort(ip, port)
}

type youtubeImagePin struct {
	log    *slog.Logger
	lookup func(ctx context.Context, host string) []string
	// works скачивает превью через данный адрес при обеих формах рукопожатия.
	works func(ctx context.Context, ip string) bool
	apply func(ip string) error
	clear func()
	// path — файл с адресом прошлого запуска; пустая строка — не запоминать.
	path string
}

type youtubeImageSaved struct {
	Addr string    `json:"addr"`
	At   time.Time `json:"at"`
}

// restore закрепляет адрес прошлого запуска сразу при старте, чтобы превью
// не ждали нового подбора. Негодный адрес заменит обычная проверка.
func (y *youtubeImagePin) restore() {
	y.clear()
	if y.path == "" {
		return
	}
	data, err := os.ReadFile(y.path)
	if err != nil {
		return
	}
	var saved youtubeImageSaved
	if json.Unmarshal(data, &saved) != nil || time.Since(saved.At) > 7*24*time.Hour {
		return
	}
	if addr := net.ParseIP(saved.Addr); addr == nil || addr.To4() == nil {
		return
	}
	if y.apply(saved.Addr) == nil && y.log != nil {
		y.log.Info("YouTube: превью закреплены за адресом прошлого запуска", "адрес", saved.Addr)
	}
}

// forget снимает закрепление и забывает адрес: сеть сменилась.
func (y *youtubeImagePin) forget() {
	y.clear()
	if y.path != "" {
		_ = os.Remove(y.path)
	}
}

func newYouTubeImagePin(p *youtubeMux, logger *slog.Logger) *youtubeImagePin {
	return &youtubeImagePin{
		log: logger,
		lookup: func(ctx context.Context, host string) []string {
			addrs, _ := dnsshield.Default.LookupNetIP(ctx, "ip4", host)
			out := make([]string, 0, len(addrs))
			for _, addr := range addrs {
				out = append(out, addr.String())
			}
			sort.Strings(out)
			return out
		},
		works: func(ctx context.Context, ip string) bool {
			pinned := context.WithValue(ctx, youtubePinKey{}, ip)
			for pass := 0; pass < 2; pass++ {
				for _, short := range []bool{false, true} {
					if !p.probeImage(pinned, "active", short).OK {
						return false
					}
				}
			}
			return true
		},
		apply: applyYouTubeImageBlock,
		clear: clearYouTubeImageBlock,
		path:  filepath.Join(defaultStateDir, "youtube-image-addr.json"),
	}
}

// pin ищет рабочий адрес превью и закрепляет его. false — такого адреса нет.
func (y *youtubeImagePin) pin(ctx context.Context) bool {
	// Пока блок стоит, DNS отдаёт для узла превью только закреплённый адрес.
	y.clear()
	type candidate struct{ ip, host string }
	seen := map[string]bool{}
	var list []candidate
	for _, host := range youtubeImageSources {
		for _, ip := range y.lookup(ctx, host) {
			if !seen[ip] {
				seen[ip] = true
				list = append(list, candidate{ip, host})
			}
		}
	}
	if ctx.Err() != nil {
		return false
	}
	// Адреса проверяются разом: негодный отвечает только по тайм-ауту, и
	// проверка по очереди оставляла превью пустыми больше минуты. Берётся
	// первый годный по порядку списка — свои адреса узла идут раньше чужих.
	type verdict struct {
		i  int
		ok bool
	}
	probeCtx, stop := context.WithCancel(ctx)
	defer stop()
	results := make(chan verdict, len(list))
	slots := make(chan struct{}, youtubeImageParallel)
	for i, c := range list {
		go func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-probeCtx.Done():
				results <- verdict{i, false}
				return
			}
			results <- verdict{i, y.works(probeCtx, c.ip)}
		}()
	}
	state := make([]int8, len(list)) // 0 — идёт, 1 — годен, -1 — нет
	picked := -1
	for done := 0; done < len(list) && picked < 0; done++ {
		v := <-results
		state[v.i] = -1
		if v.ok {
			state[v.i] = 1
		}
		for i := 0; i < len(list) && state[i] != 0; i++ {
			if state[i] == 1 {
				picked = i
				break
			}
		}
	}
	stop()
	if ctx.Err() != nil {
		return false
	}
	var tried []string
	for i, c := range list {
		if state[i] == -1 && (picked < 0 || i < picked) {
			tried = append(tried, c.ip)
		}
	}
	if picked >= 0 {
		ip, host := list[picked].ip, list[picked].host
		if err := y.apply(ip); err != nil {
			if y.log != nil {
				y.log.Warn("YouTube: рабочий адрес превью найден, но hosts закрыт для записи", "адрес", ip, "err", err)
			}
			return false
		}
		if y.path != "" {
			if data, err := json.Marshal(youtubeImageSaved{Addr: ip, At: time.Now().UTC()}); err == nil {
				_ = os.WriteFile(y.path, data, 0o644)
			}
		}
		if y.log != nil {
			y.log.Info("YouTube: превью закреплены за адресом, с которого картинка скачалась",
				"узел", youtubeImageHost, "адрес", ip, "взят_у", host, "не_прошли", strings.Join(tried, ", "))
		}
		return true
	}
	if y.log != nil {
		y.log.Warn("YouTube: превью не скачались ни с одного адреса", "не_прошли", strings.Join(tried, ", "))
	}
	return false
}

func editHostsBlock(edit func(*hosts.Hosts) (bool, error)) error {
	data, err := os.ReadFile(systemHostsPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	h := hosts.Parse(data)
	changed, err := edit(h)
	if err != nil || !changed {
		return err
	}
	return writeHostsInPlace(systemHostsPath, h.Render(), data)
}

func applyYouTubeImageBlock(ip string) error {
	err := editHostsBlock(func(h *hosts.Hosts) (bool, error) {
		return h.Apply(hosts.ManagedBlock{
			ID:      youtubeImageBlockID,
			Comment: []string{"Превью YouTube: адрес, с которого картинки доходят. Снимается при остановке обхода."},
			Entries: []hosts.Entry{{IP: ip, Host: youtubeImageHost}},
		})
	})
	if err == nil {
		_ = recordHostsBlockApplied(youtubeImageBlockID, []string{youtubeImageHost})
	}
	return err
}

func clearYouTubeImageBlock() {
	if editHostsBlock(func(h *hosts.Hosts) (bool, error) { return h.Remove(youtubeImageBlockID), nil }) == nil {
		_ = removeHostsBlockRecord(youtubeImageBlockID)
	}
}
