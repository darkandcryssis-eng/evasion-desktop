package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

//go:embed music_extension/*
var musicExtension embed.FS

const musicBrowserHost = "127.0.0.1:17681"

type browserMusic struct {
	mu       sync.Mutex
	server   *http.Server
	closed   bool
	lastPing time.Time
	err      string
}

type BrowserMusicView struct {
	Enabled   bool   `json:"enabled"`
	Connected bool   `json:"connected"`
	Folder    string `json:"folder"`
	Error     string `json:"error"`
}

type browserMusicConfig struct {
	Token string `json:"token"`
}

func browserMusicDir() string     { return filepath.Join(dataDir(), "music-extension") }
func browserMusicSetting() string { return filepath.Join(dataDir(), "music-browser.json") }

func browserMusicEnabled() bool {
	b, err := os.ReadFile(browserMusicSetting())
	return err == nil && string(b) == "true"
}

func unpackMusicExtension(dir string) (browserMusicConfig, error) {
	var cfg browserMusicConfig
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return cfg, err
	}
	config := filepath.Join(dir, "local-config.json")
	if b, err := os.ReadFile(config); err == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if key, err := hex.DecodeString(cfg.Token); err != nil || len(key) != 32 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return cfg, err
		}
		cfg.Token = hex.EncodeToString(key)
		b, err := json.Marshal(cfg)
		if err != nil {
			return cfg, err
		}
		if err = os.WriteFile(config, b, 0o600); err != nil {
			return cfg, err
		}
	}
	entries, err := musicExtension.ReadDir("music_extension")
	if err != nil {
		return cfg, err
	}
	for _, entry := range entries {
		b, err := fs.ReadFile(musicExtension, "music_extension/"+entry.Name())
		if err != nil {
			return cfg, err
		}
		if err := writeAtomic(filepath.Join(dir, entry.Name()), b); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func (m *browserMusic) handler(token string, enabled func() bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Host != musicBrowserHost || r.URL.Path != "/music/status" || r.Method != http.MethodGet ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Evasion-Music")), []byte(token)) != 1 {
			http.NotFound(w, r)
			return
		}
		m.mu.Lock()
		m.lastPing = time.Now()
		m.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Enabled bool `json:"enabled"`
		}{enabled()})
	}
}

func (m *browserMusic) start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	cfg, err := unpackMusicExtension(browserMusicDir())
	if err != nil {
		m.err = err.Error()
		return
	}
	ln, err := net.Listen("tcp4", musicBrowserHost)
	if err != nil {
		m.err = err.Error()
		return
	}
	m.server = &http.Server{Handler: m.handler(cfg.Token, browserMusicEnabled), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second}
	go func(s *http.Server) { _ = s.Serve(ln) }(m.server)
}

func (m *browserMusic) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.server != nil {
		_ = m.server.Close()
	}
}

func (a *App) GetBrowserMusic() BrowserMusicView {
	m := &a.browserMusic
	m.mu.Lock()
	defer m.mu.Unlock()
	return BrowserMusicView{Enabled: browserMusicEnabled(), Connected: !m.closed && time.Since(m.lastPing) < 10*time.Second, Folder: browserMusicDir(), Error: m.err}
}

func (a *App) SetBrowserMusicEnabled(on bool) error {
	s := "false"
	if on {
		s = "true"
	}
	return writeAtomic(browserMusicSetting(), []byte(s))
}

func (a *App) OpenBrowserMusicFolder() error {
	return openPath(browserMusicDir())
}

type musicBrowserTarget struct{ command, win, mac, url string }

var musicBrowserTargets = map[string]musicBrowserTarget{
	"chrome": {"google-chrome", "Google/Chrome/Application/chrome.exe", "Google Chrome", "chrome://extensions/"},
	"edge":   {"microsoft-edge", "Microsoft/Edge/Application/msedge.exe", "Microsoft Edge", "edge://extensions/"},
	"yandex": {"yandex-browser", "Yandex/YandexBrowser/Application/browser.exe", "Yandex", "browser://extensions/"},
	"opera":  {"opera", "Programs/Opera/launcher.exe", "Opera", "opera://extensions/"},
}

func (a *App) OpenBrowserMusic(browser string) error {
	target, ok := musicBrowserTargets[browser]
	if !ok {
		return errors.New("неизвестный браузер")
	}
	switch runtime.GOOS {
	case "windows":
		locations := []string{target.win}
		if browser == "opera" {
			locations = append(locations, "Opera/launcher.exe", "Programs/Opera/opera.exe", "Opera/opera.exe")
		}
		for _, name := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			base := os.Getenv(name)
			if base == "" {
				continue
			}
			for _, path := range locations {
				exe := filepath.Join(base, filepath.FromSlash(path))
				if _, err := os.Stat(exe); err == nil {
					return startWindowsMusicBrowser(exe, target.url)
				}
			}
		}
		return errors.New("браузер не найден; откройте " + target.url + " вручную")
	case "darwin":
		return startBrowserMusicCommand("open", "-a", target.mac, target.url)
	default:
		return startBrowserMusicCommand(target.command, target.url)
	}
}

func startBrowserMusicCommand(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
