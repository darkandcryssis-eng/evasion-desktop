package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/discordvoice"
)

// Проверка способов без участия клиента: с отдельного сокета на голосовой
// сервер уходит серия запросов IP discovery, первый — со способом. Если
// провайдер душит поток после первых пакетов, ответы на поздние запросы
// перестают приходить; способ годится, когда они приходят до конца серии.
const (
	voiceProbeRequests = 10
	voiceProbeGap      = 500 * time.Millisecond
	voiceProbeLate     = 5 // столько последних запросов считаются «поздними»
	voiceProbeLatePass = 3 // и на столько из них должен прийти ответ
)

// voiceProbes — сокеты идущих проверок: цикл десинка голоса по порту узнаёт
// проверочный запрос и применяет к нему способ проверки, а не текущий.
type voiceProbes struct {
	mu    sync.Mutex
	ports map[uint16]*voiceProbePort
	dial  func(server netip.AddrPort) (net.Conn, uint16, error)
}

type voiceProbePort struct {
	recipe voiceRecipe
	opened bool
}

func newVoiceProbes() *voiceProbes {
	return &voiceProbes{ports: make(map[uint16]*voiceProbePort), dial: func(server netip.AddrPort) (net.Conn, uint16, error) {
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(server))
		if err != nil {
			return nil, 0, err
		}
		return conn, uint16(conn.LocalAddr().(*net.UDPAddr).Port), nil
	}}
}

// outbound сообщает, что пакет с порта port — проверочный. first — это первый
// запрос сокета, перед ним идут подделки способа recipe.
func (p *voiceProbes) outbound(port uint16) (recipe voiceRecipe, first, probe bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.ports[port]
	if entry == nil {
		return voiceRecipe{}, false, false
	}
	first = !entry.opened
	entry.opened = true
	return entry.recipe, first, true
}

func (p *voiceProbes) register(port uint16, recipe voiceRecipe) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ports[port] = &voiceProbePort{recipe: recipe}
}

func (p *voiceProbes) release(port uint16) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.ports, port)
}

func (p *voiceProbes) owns(port uint16) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ports[port] != nil
}

type voiceProbeResult struct {
	recipe string
	early  int // ответов на первые запросы
	late   int // ответов на последние voiceProbeLate запросов
}

func (p *voiceProbes) run(ctx context.Context, server netip.AddrPort) []voiceProbeResult {
	results := make([]voiceProbeResult, len(voiceRecipes))
	var wg sync.WaitGroup
	for i, recipe := range voiceRecipes {
		results[i].recipe = recipe.name
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Способы идут не разом: одновременные серии выглядели бы для
			// провайдера одним всплеском.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(i) * 150 * time.Millisecond):
			}
			results[i].early, results[i].late = p.one(ctx, server, recipe)
		}()
	}
	wg.Wait()
	return results
}

func (p *voiceProbes) one(ctx context.Context, server netip.AddrPort, recipe voiceRecipe) (early, late int) {
	conn, port, err := p.dial(server)
	if err != nil {
		return 0, 0
	}
	defer conn.Close()
	p.register(port, recipe)
	defer p.release(port)
	request := make([]byte, 74)
	request[1], request[3] = 0x01, 70
	if _, err := rand.Read(request[4:8]); err != nil {
		return 0, 0
	}
	buf := make([]byte, 256)
	for i := range voiceProbeRequests {
		if ctx.Err() != nil {
			return early, late
		}
		sent := time.Now()
		if _, err := conn.Write(request); err != nil {
			return early, late
		}
		_ = conn.SetReadDeadline(sent.Add(voiceProbeGap))
		answered := false
		for !answered {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			answered = discordvoice.IsIPDiscovery(buf[:n]) && !discordvoice.IsIPDiscoveryRequest(buf[:n])
		}
		if answered {
			if i >= voiceProbeRequests-voiceProbeLate {
				late++
			} else {
				early++
			}
		}
		if wait := voiceProbeGap - time.Since(sent); wait > 0 {
			select {
			case <-ctx.Done():
				return early, late
			case <-time.After(wait):
			}
		}
	}
	return early, late
}

type voiceProbeOutcome uint8

const (
	voiceProbeNone    voiceProbeOutcome = iota // поток глохнет на каждом способе
	voiceProbeFound                            // есть способ, с которым не глохнет
	voiceProbeAllPass                          // не глохнет даже без приёмов
	voiceProbeNoReply                          // сервер не отвечал вовсе
)

// voiceProbeVerdict сводит результаты: строка для журнала, лучший способ и
// вывод. Способ без приёмов («plain») — контроль: если проходит и он, проверка
// обрыв звука не воспроизводит, и переводить клиент не на что.
func voiceProbeVerdict(results []voiceProbeResult) (summary, best string, outcome voiceProbeOutcome) {
	var parts []string
	replies, plainPass := 0, false
	for _, r := range results {
		parts = append(parts, fmt.Sprintf("%s %d+%d", r.recipe, r.early, r.late))
		replies += r.early + r.late
		pass := r.late >= voiceProbeLatePass
		if r.recipe == "plain" {
			plainPass = pass
		} else if pass && best == "" {
			best = r.recipe
		}
	}
	summary = strings.Join(parts, ", ")
	switch {
	case replies == 0:
		return summary, "", voiceProbeNoReply
	case plainPass:
		return summary, "", voiceProbeAllPass
	case best != "":
		return summary, best, voiceProbeFound
	}
	return summary, "", voiceProbeNone
}
