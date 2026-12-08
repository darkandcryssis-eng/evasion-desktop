package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Статус в Discord (Rich Presence): пока обход включён, в профиле видно
// «Играет в Evasion · Обходит блокировки» с таймером и кнопкой скачивания.
// Связь с клиентом Discord — локальный IPC (именованный канал discord-ipc-N
// в Windows, unix-сокет в macOS), без сети и без токенов.
const (
	discordPresenceClientID = "1579890672222081146"
	discordPresenceImage    = "evasion-icon"
	discordPresenceDetails  = "Обходит блокировки"
	discordPresenceButton   = "Скачать Evasion"
	discordPresenceURL      = "https://github.com/darkandcryssis-eng/evasion-desktop/releases/latest"

	discordPresenceTick    = 5 * time.Second
	discordPresenceRefresh = time.Minute
	discordIPCTimeout      = 5 * time.Second
	discordIPCMaxFrame     = 1 << 20
	discordPresenceFile    = "discord-presence.json"
)

const (
	discordOpHandshake = 0
	discordOpFrame     = 1
	discordOpClose     = 2
	discordOpPing      = 3
	discordOpPong      = 4
)

// discordIPCConn — соединение с клиентом Discord; SetDeadline ограничивает
// каждую операцию, чтобы зависший клиент не держал цикл статуса.
type discordIPCConn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

type discordActivity struct {
	Details    string                  `json:"details,omitempty"`
	State      string                  `json:"state,omitempty"`
	Type       int                     `json:"type"`
	Timestamps *discordActivityTimes   `json:"timestamps,omitempty"`
	Assets     *discordActivityAssets  `json:"assets,omitempty"`
	Buttons    []discordActivityButton `json:"buttons,omitempty"`
}

type discordActivityTimes struct {
	Start int64 `json:"start,omitempty"`
}

type discordActivityAssets struct {
	LargeImage string `json:"large_image,omitempty"`
	LargeText  string `json:"large_text,omitempty"`
}

type discordActivityButton struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

func evasionActivity(startedAt time.Time) *discordActivity {
	act := &discordActivity{
		Details: discordPresenceDetails,
		Assets:  &discordActivityAssets{LargeImage: discordPresenceImage, LargeText: "Evasion"},
		Buttons: []discordActivityButton{{Label: discordPresenceButton, URL: discordPresenceURL}},
	}
	if !startedAt.IsZero() {
		act.Timestamps = &discordActivityTimes{Start: startedAt.Unix()}
	}
	return act
}

func writeDiscordFrame(w io.Writer, op uint32, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	frame := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint32(frame[0:4], op)
	binary.LittleEndian.PutUint32(frame[4:8], uint32(len(body)))
	copy(frame[8:], body)
	_, err = w.Write(frame)
	return err
}

func readDiscordFrame(r io.Reader) (uint32, []byte, error) {
	var head [8]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	op, n := binary.LittleEndian.Uint32(head[0:4]), binary.LittleEndian.Uint32(head[4:8])
	if n > discordIPCMaxFrame {
		return 0, nil, fmt.Errorf("discord ipc: кадр %d байт", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return op, body, nil
}

type discordIPCMessage struct {
	Cmd     string          `json:"cmd"`
	Evt     string          `json:"evt"`
	Nonce   string          `json:"nonce"`
	Data    json.RawMessage `json:"data"`
	Code    int             `json:"code"`
	Message string          `json:"message"`
}

func (m discordIPCMessage) err() error {
	if m.Evt == "ERROR" {
		var d struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(m.Data, &d)
		return fmt.Errorf("discord ipc: %s (%d)", d.Message, d.Code)
	}
	return nil
}

// awaitDiscord читает кадры до ответа с нужным nonce (или READY при пустом
// nonce), отвечая на ping.
func awaitDiscord(c discordIPCConn, nonce string) (discordIPCMessage, error) {
	for {
		op, body, err := readDiscordFrame(c)
		if err != nil {
			return discordIPCMessage{}, err
		}
		var m discordIPCMessage
		_ = json.Unmarshal(body, &m)
		switch op {
		case discordOpPing:
			if err := writeDiscordFrame(c, discordOpPong, json.RawMessage(body)); err != nil {
				return m, err
			}
		case discordOpClose:
			return m, fmt.Errorf("discord ipc: закрыто клиентом: %s (%d)", m.Message, m.Code)
		case discordOpFrame:
			if nonce == "" && m.Evt == "READY" {
				return m, nil
			}
			if nonce != "" && m.Nonce == nonce {
				return m, m.err()
			}
		}
	}
}

func discordHandshake(c discordIPCConn, clientID string) error {
	_ = c.SetDeadline(time.Now().Add(discordIPCTimeout))
	if err := writeDiscordFrame(c, discordOpHandshake, map[string]any{"v": 1, "client_id": clientID}); err != nil {
		return err
	}
	_, err := awaitDiscord(c, "")
	return err
}

func discordSetActivity(c discordIPCConn, act *discordActivity) error {
	var b [8]byte
	_, _ = rand.Read(b[:])
	nonce := hex.EncodeToString(b[:])
	_ = c.SetDeadline(time.Now().Add(discordIPCTimeout))
	args := map[string]any{"pid": os.Getpid(), "activity": act}
	if err := writeDiscordFrame(c, discordOpFrame, map[string]any{"cmd": "SET_ACTIVITY", "args": args, "nonce": nonce}); err != nil {
		return err
	}
	_, err := awaitDiscord(c, nonce)
	return err
}

type discordPresenceSettings struct {
	Enabled bool `json:"enabled"`
}

type discordPresence struct {
	mu       sync.Mutex
	path     string
	enabled  bool
	dial     func() (discordIPCConn, error)
	clientID string
	wake     chan struct{}

	// Состояние цикла; трогает только run (и stop после его завершения).
	conn     discordIPCConn
	shown    *discordActivity
	shownAt  time.Time
	lastFail string
}

func newDiscordPresence(dir string) *discordPresence {
	p := &discordPresence{path: filepath.Join(dir, discordPresenceFile), enabled: true, dial: dialDiscordIPC, clientID: discordPresenceClientID, wake: make(chan struct{}, 1)}
	if b, err := os.ReadFile(p.path); err == nil && len(b) < 4096 {
		s := discordPresenceSettings{Enabled: true}
		if json.Unmarshal(b, &s) == nil {
			p.enabled = s.Enabled
		}
	}
	return p
}

func (p *discordPresence) isEnabled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enabled
}

func (p *discordPresence) setEnabled(on bool) error {
	p.mu.Lock()
	b, _ := json.MarshalIndent(discordPresenceSettings{Enabled: on}, "", "  ")
	err := os.MkdirAll(filepath.Dir(p.path), 0o755)
	if err == nil {
		err = writeAtomic(p.path, b)
	}
	if err == nil {
		p.enabled = on
	}
	p.mu.Unlock()
	p.poke()
	return err
}

func (p *discordPresence) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func sameActivity(a, b *discordActivity) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (p *discordPresence) drop() {
	if p.conn != nil {
		_ = p.conn.Close()
	}
	p.conn, p.shown = nil, nil
}

// sync приводит статус в Discord к want: nil — статус снят. Клиент Discord
// может быть не запущен или перезапущен; тогда попытка повторится на
// следующем тике, а показанный статус переотправляется раз в минуту, чтобы
// вернуться после перезапуска Discord.
func (p *discordPresence) sync(want *discordActivity, now time.Time) error {
	if want == nil {
		if p.conn == nil {
			return nil
		}
		err := discordSetActivity(p.conn, nil)
		p.drop()
		return err
	}
	if p.conn != nil && sameActivity(p.shown, want) && now.Sub(p.shownAt) < discordPresenceRefresh {
		return nil
	}
	if p.conn == nil {
		c, err := p.dial()
		if err != nil {
			return err
		}
		if err := discordHandshake(c, p.clientID); err != nil {
			_ = c.Close()
			return err
		}
		p.conn = c
	}
	if err := discordSetActivity(p.conn, want); err != nil {
		p.drop()
		return err
	}
	p.shown, p.shownAt = want, now
	return nil
}

func (p *discordPresence) run(ctx context.Context, desired func() *discordActivity, logf func(string)) {
	t := time.NewTicker(discordPresenceTick)
	defer t.Stop()
	for {
		var want *discordActivity
		if p.isEnabled() {
			want = desired()
		}
		err := p.sync(want, time.Now())
		fail := ""
		if err != nil {
			fail = err.Error()
		}
		// Discord без запуска — обычное дело: в журнал только смена состояния.
		if fail != p.lastFail && logf != nil {
			if fail == "" && want != nil {
				logf("Статус в Discord показан")
			} else if fail != "" && want != nil {
				logf("Статус в Discord недоступен: " + fail)
			}
		}
		p.lastFail = fail
		select {
		case <-ctx.Done():
			if p.conn != nil {
				_ = discordSetActivity(p.conn, nil)
				p.drop()
			}
			return
		case <-t.C:
		case <-p.wake:
		}
	}
}

var errDiscordIPCUnavailable = errors.New("Discord не запущен")

// DiscordPresenceState — переключатель «Статус в Discord» в настройках.
type DiscordPresenceState struct {
	Enabled bool `json:"enabled"`
}

func (a *App) GetDiscordPresence() DiscordPresenceState {
	if a.presence == nil {
		return DiscordPresenceState{}
	}
	return DiscordPresenceState{Enabled: a.presence.isEnabled()}
}

func (a *App) SetDiscordPresence(enabled bool) (DiscordPresenceState, error) {
	if a.presence == nil {
		return DiscordPresenceState{}, errors.New("статус в Discord недоступен")
	}
	if err := a.presence.setEnabled(enabled); err != nil {
		return a.GetDiscordPresence(), fmt.Errorf("не удалось сохранить выбор: %w", err)
	}
	return a.GetDiscordPresence(), nil
}

// presenceActivity — статус для текущего состояния обхода: только пока
// движок обходит (не в режиме наблюдения), с таймером от его запуска.
func (a *App) presenceActivity() *discordActivity {
	st := a.engine.snapshot()
	if st.Phase != phaseRunning || st.Options.Observe {
		return nil
	}
	started, _ := time.Parse(time.RFC3339, st.StartedAt)
	return evasionActivity(started)
}

func (a *App) startDiscordPresence(ctx context.Context) {
	a.presence = newDiscordPresence(dataDir())
	ctx, a.stopPresence = context.WithCancel(ctx)
	done := make(chan struct{})
	a.presenceDone = done
	go func() {
		defer close(done)
		a.presence.run(ctx, a.presenceActivity, a.engine.note)
	}()
}

// stopDiscordPresence снимает статус при выходе (не дольше пары секунд).
func (a *App) stopDiscordPresence() {
	if a.stopPresence == nil {
		return
	}
	a.stopPresence()
	select {
	case <-a.presenceDone:
	case <-time.After(2 * time.Second):
	}
}
