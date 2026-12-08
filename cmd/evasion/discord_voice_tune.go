package main

import (
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/packet"
)

// voiceRecipe — один способ открыть голосовой UDP-поток Discord. Какой из них
// проходит, зависит от провайдера, поэтому способ не задан жёстко, а
// подбирается по тому, идёт ли после открытия звук от сервера.
type voiceRecipe struct {
	name    string
	cover   voiceCover // посторонние датаграммы с обычным TTL перед запросом
	ttl     bool       // подделки с коротким TTL
	badsum  bool       // подделки с битой суммой UDP
	payload voicePayload
	repeats int
}

type voiceCover uint8

const (
	voiceCoverNone voiceCover = iota
	voiceCoverQUIC            // QUIC Initial к постороннему сайту
	voiceCoverZero            // нулевая датаграмма без признаков протокола
	voiceCoverSTUN            // запрос STUN Binding
)

var voiceRecipes = []voiceRecipe{
	{name: "cover", cover: voiceCoverQUIC, repeats: voiceDecoyRepeats},
	{name: "cover-zero", cover: voiceCoverZero, repeats: voiceDecoyRepeats},
	{name: "cover-stun", cover: voiceCoverSTUN, repeats: voiceDecoyRepeats},
	{name: "cover+ttl+badsum", cover: voiceCoverQUIC, ttl: true, badsum: true, repeats: voiceDecoyRepeats},
	{name: "ttl+badsum", ttl: true, badsum: true, repeats: voiceDecoyRepeats},
	{name: "ttl-quic", ttl: true, payload: voicePayloadQUIC, repeats: voiceDecoyRepeats},
	{name: "badsum-quic", badsum: true, payload: voicePayloadQUIC, repeats: voiceDecoyRepeats},
	{name: "cover-2", cover: voiceCoverQUIC, repeats: 2},
	// Без приёмов: если поток режется из-за самих подделок.
	{name: "plain"},
}

const (
	// voiceTuneMisses — столько запросов подряд без ответа сервера, после
	// которых берётся следующий способ.
	voiceTuneMisses = 3
	// voiceTuneReplyWait — сколько ждать ответа на запрос, прежде чем считать
	// его неотвеченным.
	voiceTuneReplyWait = 400 * time.Millisecond
	// voiceTuneRest — пауза между проверками способов по одному серверу.
	voiceTuneRest = 5 * time.Minute
)

var voiceRecipePath = filepath.Join(defaultStateDir, "voice-recipe-v2.txt")

// voiceReconnect — как заставить клиент Discord открыть голосовой поток заново
// (обрыв управляющего соединения голоса). Задаёт локальный прокси Discord.
var voiceReconnect atomic.Pointer[func()]

// voiceTuner ведёт подбор способа. Запросы считает цикл десинка голоса,
// исход потока сообщает наблюдение за потоком, поэтому состояние под замком.
type voiceTuner struct {
	path string

	mu       sync.Mutex
	current  int
	pending  int       // запросов без ответа на текущем способе
	lastSent time.Time // когда ушёл последний запрос
	proven   bool      // на текущем способе звук от сервера шёл
	requests int
	replies  int
}

func newVoiceTuner(path string) *voiceTuner {
	t := &voiceTuner{path: path}
	if data, err := os.ReadFile(path); err == nil {
		name := strings.TrimSpace(string(data))
		for i, r := range voiceRecipes {
			if r.name == name {
				t.current = i
			}
		}
	}
	return t
}

func (t *voiceTuner) recipe() voiceRecipe {
	t.mu.Lock()
	defer t.mu.Unlock()
	return voiceRecipes[t.current]
}

func (t *voiceTuner) counts() (requests, replies int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.requests, t.replies
}

func (t *voiceTuner) advance() {
	t.current = (t.current + 1) % len(voiceRecipes)
	t.pending, t.proven = 0, false
}

// request отмечает исходящий запрос и возвращает способ для него. changed —
// способ только что сменился.
func (t *voiceTuner) request(now time.Time) (recipe voiceRecipe, changed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.requests++
	if t.pending >= voiceTuneMisses && now.Sub(t.lastSent) >= voiceTuneReplyWait {
		t.advance()
		changed = true
	}
	t.pending++
	t.lastSent = now
	return voiceRecipes[t.current], changed
}

// reply отмечает ответ сервера на запрос.
func (t *voiceTuner) reply() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.replies++
	t.pending = 0
}

// flowAlive отмечает, что на способе recipe звук от сервера пошёл. first —
// способ подтверждён впервые.
func (t *voiceTuner) flowAlive(recipe string) (first bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if voiceRecipes[t.current].name != recipe {
		return false
	}
	if t.proven {
		return false
	}
	t.proven = true
	if t.path != "" {
		_ = os.MkdirAll(filepath.Dir(t.path), 0o755)
		_ = os.WriteFile(t.path, []byte(recipe+"\n"), 0o644)
	}
	return true
}

// adopt переводит подбор на способ name, прошедший проверку.
func (t *voiceTuner) adopt(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, r := range voiceRecipes {
		if r.name == name {
			t.current, t.pending, t.proven = i, 0, false
		}
	}
	if t.path != "" {
		_ = os.MkdirAll(filepath.Dir(t.path), 0o755)
		_ = os.WriteFile(t.path, []byte(name+"\n"), 0o644)
	}
}

// buildVoiceRecipe собирает пакеты для запроса pkt: подделки способа, затем
// сам запрос. Сорвавшаяся сборка подделки её пропускает, запрос уходит всегда.
func buildVoiceRecipe(pkt capture.Packet, r voiceRecipe, ttl uint8) []capture.Packet {
	var out []capture.Packet
	out = append(out, buildVoiceCoversOf(pkt, r.cover, r.repeats)...)
	if r.ttl || r.badsum {
		if payload, _, ok := voiceUDPPayload(pkt); ok {
			fake := voiceFakePayload(len(payload), r.payload)
			add := func(fool discordvoice.Fooling, ttl uint8) {
				for range r.repeats {
					if decoy, err := discordvoice.BuildDecoy(pkt.Data, fool, ttl, fake); err == nil {
						out = append(out, capture.Packet{Data: decoy, Dir: pkt.Dir, Reinject: pkt.Reinject})
					}
				}
			}
			if r.ttl {
				add(discordvoice.FoolTTL, ttl)
			}
			if r.badsum {
				add(discordvoice.FoolBadChecksum, voiceBadsumTTL)
			}
		}
	}
	return append(out, pkt)
}

func voiceUDPPayload(pkt capture.Packet) (payload []byte, srcPort uint16, ok bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoUDP {
		return nil, 0, false
	}
	u, ok := d.UDP(pkt.Data)
	if !ok {
		return nil, 0, false
	}
	payload, ok = d.Payload(pkt.Data)
	return payload, u.SrcPort(), ok
}

// isDiscordVoiceReply сообщает, что входящая датаграмма — ответ голосового
// сервера Discord: ответ IP discovery либо ответ STUN с порта медиа.
func isDiscordVoiceReply(pkt capture.Packet) bool {
	payload, srcPort, ok := voiceUDPPayload(pkt)
	if !ok {
		return false
	}
	if discordvoice.IsIPDiscovery(payload) && !discordvoice.IsIPDiscoveryRequest(payload) {
		return true
	}
	return isVoiceMediaPort(srcPort) && len(payload) >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xA4 && payload[7] == 0x42
}

// buildVoiceCoversOf собирает посторонние датаграммы вида kind к адресату pkt.
// Они идут с обычным TTL и верными суммами: DPI видит их наверняка и судит о
// потоке по ним, а голосовой сервер чужое молча отбрасывает.
func buildVoiceCoversOf(pkt capture.Packet, kind voiceCover, repeats int) []capture.Packet {
	var payload []byte
	switch kind {
	case voiceCoverQUIC:
		return buildVoiceCovers(pkt, repeats)
	case voiceCoverZero:
		payload = make([]byte, 64)
	case voiceCoverSTUN:
		payload = make([]byte, 20)
		copy(payload, []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42})
		if _, err := rand.Read(payload[8:]); err != nil {
			return nil
		}
	default:
		return nil
	}
	cover, err := discordvoice.BuildCover(pkt.Data, payload, voiceBadsumTTL)
	if err != nil {
		return nil
	}
	out := make([]capture.Packet, 0, repeats)
	for range repeats {
		out = append(out, capture.Packet{Data: cover, Dir: pkt.Dir, Reinject: pkt.Reinject})
	}
	return out
}

func voiceUDPPorts(pkt capture.Packet) (src, dst uint16, ok bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoUDP {
		return 0, 0, false
	}
	u, ok := d.UDP(pkt.Data)
	if !ok {
		return 0, 0, false
	}
	return u.SrcPort(), u.DstPort(), true
}

// voiceDiscoveryRequest сообщает, что pkt — запрос IP discovery клиента к
// голосовому серверу Discord по IPv4, и возвращает сервер и порт клиента.
func voiceDiscoveryRequest(pkt capture.Packet) (server netip.AddrPort, clientPort uint16, ok bool) {
	payload, _, hasPayload := voiceUDPPayload(pkt)
	src, dst, hasPorts := voiceUDPPorts(pkt)
	addr := voicePacketDestination(pkt)
	if !hasPayload || !hasPorts || !addr.Is4() || !discordvoice.IsIPDiscoveryRequest(payload) {
		return netip.AddrPort{}, 0, false
	}
	return netip.AddrPortFrom(addr, dst), src, true
}
