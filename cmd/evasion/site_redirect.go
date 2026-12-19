package main

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/tcpredirect"
)

// transparentRedirector abstracts the WinDivert <-> gVisor transparent TCP
// redirector so metaReserve can use it in production on Windows and fall back
// cleanly to PAC in unit tests or on non-Windows platforms.
type transparentRedirector interface {
	SetDomains(domains []string)
	Observe(host string, ip netip.Addr, ttl time.Duration)
	Active() bool
	Close()
}

type siteRedirector struct {
	ctx     context.Context
	cancel  context.CancelFunc
	domains *tcpredirect.DomainTable
	bridge  *tcpredirect.Bridge
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)
	log     *slog.Logger

	mu     sync.Mutex
	seeded map[string]time.Time
}

const seedCooldown = 5 * time.Minute

// startSiteTransparentRedirect starts the WinDivert <-> gVisor transparent TCP
// redirector on Windows when settings is the real Windows WinINET PAC backend.
// Returns nil on non-Windows or when WinDivert is unavailable (allowing PAC fallback).
func startSiteTransparentRedirect(parent context.Context, reserve *metaReserve, settings pacSettings, logger *slog.Logger) transparentRedirector {
	if runtime.GOOS != "windows" {
		return nil
	}
	if _, realWin := settings.(windowsPACSettings); !realWin {
		return nil
	}

	ctx, cancel := context.WithCancel(parent)
	domains := tcpredirect.NewDomainTable(nil)
	bridge, err := tcpredirect.Start(ctx, tcpredirect.BridgeOptions{
		Domains: domains,
		DialTunnel: func(dctx context.Context, host string, remote netip.AddrPort) (net.Conn, error) {
			return reserve.Dial(dctx, "tcp", tcpredirect.TargetAddr(host, remote))
		},
		DialDirect: func(dctx context.Context, remote netip.AddrPort) (net.Conn, error) {
			return reserve.direct(dctx, "tcp", remote.String())
		},
		OnFlow: func(sni string, tunneled bool) {
			if tunneled && sni != "" {
				reserve.noteYouTube(sni)
			}
		},
		Priority: pipelinePriorityTCPRedirect,
		Logger:   logger,
	})
	if err != nil {
		cancel()
		if logger != nil {
			logger.Warn("прозрачный TCP-редирект (gvisor) недоступен; используется запасной PAC", "err", err)
		}
		return nil
	}

	if logger != nil {
		logger.Info("прозрачный TCP-редирект (WinDivert <-> gvisor) готов; системный PAC Windows не требуется")
	}

	return &siteRedirector{
		ctx:     ctx,
		cancel:  cancel,
		domains: domains,
		bridge:  bridge,
		lookup: func(lctx context.Context, host string) ([]netip.Addr, error) {
			return dnsshield.Default.LookupNetIP(lctx, "ip", host)
		},
		log:    logger,
		seeded: make(map[string]time.Time, 32),
	}
}

func (s *siteRedirector) SetDomains(domains []string) {
	if s == nil {
		return
	}
	s.domains.SetDomains(domains)
	if len(domains) > 0 {
		go s.seedHosts(domains)
	}
}

func (s *siteRedirector) Observe(host string, ip netip.Addr, ttl time.Duration) {
	if s == nil {
		return
	}
	s.domains.Observe(host, ip, ttl)
}

func (s *siteRedirector) Active() bool {
	return s != nil && s.bridge.Active()
}

func (s *siteRedirector) Close() {
	if s == nil {
		return
	}
	s.cancel()
	s.bridge.Close()
}

// seedHosts proactively resolves primary hostnames for newly activated reserve
// domains via dnsshield (and OS fallback) so the very first TCP SYN hits the
// transparent redirect table even for IP-blocked CDNs.
func (s *siteRedirector) seedHosts(domains []string) {
	if s.ctx.Err() != nil {
		return
	}
	candidates := seedCandidatesForDomains(domains)
	now := time.Now()
	var todo []string
	s.mu.Lock()
	for _, h := range candidates {
		if at, ok := s.seeded[h]; !ok || now.Sub(at) >= seedCooldown {
			s.seeded[h] = now
			todo = append(todo, h)
		}
	}
	s.mu.Unlock()
	if len(todo) == 0 {
		return
	}

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, host := range todo {
		if s.ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
			defer cancel()
			if s.lookup != nil {
				if ips, err := s.lookup(lctx, h); err == nil {
					for _, ip := range ips {
						s.domains.Observe(h, ip, 15*time.Minute)
					}
				}
			}
		}(host)
	}
	wg.Wait()
}

func seedCandidatesForDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains)*2)
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" {
			return
		}
		seen[h] = struct{}{}
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d == "" {
			continue
		}
		add(d)
		if !strings.HasPrefix(d, "www.") && strings.Count(d, ".") == 1 {
			add("www." + d)
		}
		switch d {
		case "ytimg.com":
			add("i.ytimg.com")
			add("s.ytimg.com")
		case "googlevideo.com":
			add("redirector.googlevideo.com")
		case "cdninstagram.com":
			add("static.cdninstagram.com")
		case "fbcdn.net":
			add("scontent.xx.fbcdn.net")
		case "discord.com":
			add("updates.discord.com")
		case "discord.gg":
			add("gateway.discord.gg")
		case "discordapp.com":
			add("cdn.discordapp.com")
		case "discordapp.net":
			add("media.discordapp.net")
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	return out
}
