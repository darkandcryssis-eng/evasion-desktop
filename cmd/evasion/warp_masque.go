package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/warp"
)

var masqueProbeRoots *x509.CertPool

// MASQUE — запасной транспорт WARP: тот же Cloudflare, но пакеты идут внутри
// HTTP/3 на порт 443, как у официального клиента. Пробуется, когда WireGuard
// не поднялся на проверенной паре, и в конце, если не помогла ни одна
// маскировка. Когда MASQUE заработал, все туннели начинают с него.
const (
	warpMasqueProvenFile  = "warp-masque-proven"
	warpMasqueEnrollTries = 3
)

var (
	openMasqueTunnel = tunnel.OpenMasque
	warpEnrollMasque = warp.EnrollMasque
)

// masqueStateFile — файл устройства MASQUE рядом с файлом WireGuard того же
// туннеля: у MASQUE своё устройство, WireGuard на нём уже не работает.
func masqueStateFile(stateFile string) string {
	return strings.TrimSuffix(stateFile, ".json") + "-masque.json"
}

func loadMasqueAccount(path string) (*warp.MasqueAccount, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return warp.UnmarshalMasqueAccount(data)
}

func saveMasqueAccount(path string, m *warp.MasqueAccount) error {
	data, err := m.Marshal()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("создание каталога состояния: %w", err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("сохранение устройства MASQUE: %w", err)
	}
	return nil
}

func masqueProven(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, warpMasqueProvenFile))
	return err == nil
}

func setMasqueProven(dir string, ok bool) {
	path := filepath.Join(dir, warpMasqueProvenFile)
	if ok {
		_ = os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
		return
	}
	_ = os.Remove(path)
}

// withWARPAPI выполняет запрос к API Cloudflare несколько раз коротким клиентом.
func withWARPAPI[T any](ctx context.Context, tries int, call func(context.Context, *http.Client) (T, error)) (T, error) {
	var (
		out T
		err error
	)
	// Fallback IPs for api.cloudflareclient.com. Keep the request URL intact
	// so TLS still verifies the public hostname, also when DNS is blocked.
	edges := []string{"", "172.66.3.170", "162.159.143.174"}
	for attempt := 0; attempt < tries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer((100 * time.Millisecond) << min(attempt-1, 3))
			select {
			case <-ctx.Done():
				timer.Stop()
				return out, ctx.Err()
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		rctx, cancel := context.WithTimeout(ctx, warpRegisterWait)
		transport := &http.Transport{TLSHandshakeTimeout: warpRegisterWait / 2, DisableKeepAlives: true}
		if ip := edges[attempt%len(edges)]; ip != "" {
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == net.JoinHostPort(warpRegisterHost, "443") {
					addr = net.JoinHostPort(ip, "443")
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
		}
		client := &http.Client{Timeout: warpRegisterWait, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		out, err = call(rctx, client)
		cancel()
		transport.CloseIdleConnections()
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return out, err
}

// masqueAccountFor возвращает устройство MASQUE туннеля: сохранённое или
// новое, переведённое на MASQUE (из запаса или свежая регистрация).
func masqueAccountFor(ctx context.Context, dir, stateFile string) (*warp.MasqueAccount, error) {
	path := filepath.Join(dir, masqueStateFile(stateFile))
	if m, err := loadMasqueAccount(path); err == nil {
		return m, nil
	}
	base, ok := takeWARPPoolAccount(dir)
	if !ok {
		var err error
		base, err = withWARPAPI(ctx, warpMasqueEnrollTries, warpRegister)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errWARPRegister, err)
		}
	}
	m, err := withWARPAPI(ctx, warpMasqueEnrollTries, func(ctx context.Context, c *http.Client) (*warp.MasqueAccount, error) {
		return warpEnrollMasque(ctx, c, base)
	})
	if err != nil {
		return nil, err
	}
	if err := saveMasqueAccount(path, m); err != nil {
		return nil, err
	}
	return m, nil
}

// openMasqueWARP поднимает туннель WARP через MASQUE и проверяет, что через
// него проходят и TCP, и UDP.
func openMasqueWARP(ctx context.Context, dir, stateFile string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	started := time.Now()
	m, err := masqueAccountFor(ctx, dir, stateFile)
	if err != nil {
		return nil, fmt.Errorf("MASQUE: устройство: %w", err)
	}
	logger.Info(warpOwner(stateFile)+": WARP пробую MASQUE", "узел", m.EndpointV4)
	tn, err := openMasqueTunnel(ctx, tunnel.MasqueOptions{Account: m, Logger: logger})
	if err != nil {
		setMasqueProven(dir, false)
		return nil, fmt.Errorf("MASQUE: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = (tunnel.Supervisor{Logger: logger, Roots: masqueProbeRoots}).Verify(pctx, tn, tunnel.ServiceHTTPS, true)
	if err != nil {
		_ = tn.Close()
		setMasqueProven(dir, false)
		return nil, fmt.Errorf("MASQUE: туннель поднят, но трафик не идёт: %w", err)
	}
	setMasqueProven(dir, true)
	logger.Info(warpOwner(stateFile)+": WARP туннель готов", "транспорт", "MASQUE", "пир", tn.Endpoint(), "подъём_мс", time.Since(started).Milliseconds())
	return tn, nil
}

// errMasqueSkipped — MASQUE ещё не пробовали.
var errMasqueSkipped = errors.New("MASQUE не пробовался")

// warpMasqueRetry — как часто после неудачи WireGuard снова пробовать MASQUE,
// если он ещё ни разу не заработал: каждая попытка стоит до 10 с.
const warpMasqueRetry = 5 * time.Minute

// masqueFallback решает, когда пробовать MASQUE для туннеля с собственным
// циклом подъёма (звонки Telegram).
type masqueFallback struct {
	dir, stateFile string
	now            func() time.Time
	open           func(context.Context, string, string, *slog.Logger) (*tunnel.Tunnel, error)

	mu    sync.Mutex
	tried time.Time
}

func newMasqueFallback(dir, stateFile string) *masqueFallback {
	return &masqueFallback{dir: dir, stateFile: stateFile, now: time.Now, open: openMasqueWARP}
}

func (f *masqueFallback) due() bool {
	if masqueProven(f.dir) {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if !f.tried.IsZero() && now.Sub(f.tried) < warpMasqueRetry {
		return false
	}
	f.tried = now
	return true
}

// wrap: проверенный MASQUE идёт первым, иначе MASQUE пробуется после
// неудачи WireGuard.
func (f *masqueFallback) wrap(ctx context.Context, wireguard func() (tgUDPTunnel, error), logger *slog.Logger) (tgUDPTunnel, error) {
	if masqueProven(f.dir) {
		if tn, err := f.open(ctx, f.dir, f.stateFile, logger); err == nil {
			return tn, nil
		} else if ctx.Err() != nil {
			return nil, err
		}
	}
	tn, err := wireguard()
	if err == nil || ctx.Err() != nil || !f.due() {
		return tn, err
	}
	mtn, merr := f.open(ctx, f.dir, f.stateFile, logger)
	if merr != nil {
		return nil, fmt.Errorf("%w; %v", err, merr)
	}
	return mtn, nil
}
