package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/updatesign"
	"github.com/fitting-1c/evasion/dnsshield"
)

// appVersion задаёт сборка релиза: -ldflags "-X main.appVersion=0.1.7".
// Локальная сборка остаётся "dev" и обновлений не ищет.
var appVersion = "dev"

var updateFirstCheck = 10 * time.Second

// updateReleases — страница релизов; проверочная сборка может подменить её
// через -X main.updateReleases=... и обновляться с тестового сервера.
var updateReleases = "https://github.com/darkandcryssis-eng/evasion-desktop/releases"

// updateMirrors — дополнительные зеркала релизов через запятую (можно задать
// через -X main.updateMirrors=https://mirror1/releases,https://mirror2/releases).
// Каждое зеркало проверяется тем же Ed25519-ключом updatePublicKey.
var updateMirrors = ""

var updatePublicKey = updatesign.ReleasePublicKey

const (
	updateAsset           = "Evasion.exe"
	updateAssetMac        = "Evasion-macOS.zip"
	updateInterval        = 2 * time.Minute
	updateDownloadTimeout = 15 * time.Minute
	maxUpdateSize         = 256 << 20
	updatedFromFlag       = "--updated-from="
	resumeFlag            = "--resume="
	// Старая копия останавливает игровой фильтр и движок, до stopTimeout каждый.
	oldCopyExitWait = 2*stopTimeout + 15*time.Second
)

// UpdateState — что оболочка знает о новых версиях.
type UpdateState struct {
	Current     string `json:"current"`
	Latest      string `json:"latest"`
	Available   bool   `json:"available"`
	Manual      bool   `json:"manual"`
	URL         string `json:"url"`
	Checking    bool   `json:"checking"`
	Downloading bool   `json:"downloading"`
	Progress    int    `json:"progress"`
	Error       string `json:"error"`
	CheckedAt   string `json:"checkedAt"`
}

// updater ищет новый релиз на GitHub и заменяет Evasion.exe по запросу
// пользователя. Версию берёт из адреса, на который ведёт releases/latest:
// у этого запроса нет лимита, в отличие от api.github.com.
type updater struct {
	mu           sync.Mutex
	state        UpdateState
	releases     string
	mirrors      []string
	activeMirror string
	publicKey    string
	client       *http.Client
	exePath      func() (string, error)
	launch       func(exe string, args ...string) error
	announce     func(latest string) // найдена новая версия: показать уведомление
}

func newUpdater() *updater {
	return &updater{
		state:     UpdateState{Current: appVersion, Manual: runtime.GOOS == "darwin"},
		releases:  updateReleases,
		mirrors:   splitMirrorList(updateMirrors),
		publicKey: updatePublicKey,
		client:    &http.Client{CheckRedirect: checkUpdateRedirect, Transport: dnsshield.Default.HTTPTransport()},
		exePath:   currentExecutable,
		launch:    launchUpdatedCopy,
	}
}

func (u *updater) releaseBases(preferActive bool) []string {
	var bases []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		b := strings.TrimRight(strings.TrimSpace(raw), "/")
		if b == "" {
			return
		}
		if _, ok := seen[b]; ok {
			return
		}
		seen[b] = struct{}{}
		bases = append(bases, b)
	}
	if preferActive {
		u.mu.Lock()
		active := u.activeMirror
		u.mu.Unlock()
		if active != "" {
			add(active)
		}
	}
	add(u.releases)
	for _, m := range u.mirrors {
		add(m)
	}
	return bases
}

func checkUpdateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("слишком много перенаправлений обновления")
	}
	if len(via) == 0 {
		return nil
	}
	from, to := via[0].URL, req.URL
	if from.Scheme != to.Scheme {
		return errors.New("обновление перенаправлено на незащищённый адрес")
	}
	if strings.EqualFold(to.Host, from.Host) {
		return nil
	}
	if from.Scheme == "https" && strings.EqualFold(from.Host, "github.com") &&
		strings.Contains(from.Path, "/releases/download/") && strings.EqualFold(to.Host, "release-assets.githubusercontent.com") {
		return nil
	}
	return errors.New("обновление перенаправлено на неизвестный сервер")
}

func launchUpdatedCopy(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

func currentExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func (u *updater) snapshot() UpdateState {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state
}

func (u *updater) change(fn func(*UpdateState)) UpdateState {
	u.mu.Lock()
	fn(&u.state)
	defer u.mu.Unlock()
	return u.state
}

// parseVersion разбирает "v1.2.3" в числа; ok=false для "dev" и мусора.
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) == 0 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func versionNewer(latest, current string) bool {
	l, ok := parseVersion(latest)
	c, ok2 := parseVersion(current)
	if !ok || !ok2 {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

// latestTag возвращает тег последнего релиза ("v0.1.7"), перебирая настроенные
// зеркала по порядку.
func (u *updater) latestTag(ctx context.Context) (string, error) {
	tag, base, err := u.latestTagWithMirror(ctx)
	if err != nil {
		return "", err
	}
	u.mu.Lock()
	u.activeMirror = base
	u.mu.Unlock()
	return tag, nil
}

func (u *updater) latestTagWithMirror(ctx context.Context) (string, string, error) {
	bases := u.releaseBases(false)
	var lastErr error
	for _, base := range bases {
		tag, err := u.latestTagFrom(ctx, base)
		if err == nil {
			return tag, base, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("релизов пока нет")
	}
	return "", "", lastErr
}

func (u *updater) latestTagFrom(ctx context.Context, releasesBase string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, releasesBase+"/latest", nil)
	if err != nil {
		return "", err
	}
	resp, err := u.client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			base, perr := url.Parse(releasesBase)
			final := resp.Request.URL
			tag := path.Base(final.Path)
			if _, ok := parseVersion(tag); perr == nil && ok && final.Scheme == base.Scheme &&
				strings.EqualFold(final.Host, base.Host) && final.Path == base.Path+"/tag/"+tag &&
				strings.HasPrefix(tag, "v") {
				return tag, nil
			}
			// Fall through to static manifest check for mirrors without redirect support.
			if tag, merr := u.latestTagManifest(reqCtx, releasesBase); merr == nil {
				return tag, nil
			}
			return "", errors.New("релизов пока нет")
		}
		// Non-200 on /latest: try static manifest latest.json before failing mirror.
		if tag, merr := u.latestTagManifest(reqCtx, releasesBase); merr == nil {
			return tag, nil
		}
		return "", fmt.Errorf("GitHub ответил %s", resp.Status)
	}
	return "", err
}

func (u *updater) latestTagManifest(ctx context.Context, releasesBase string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesBase+"/latest.json", nil)
	if err != nil {
		return "", err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("latest.json: HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	var manifest struct {
		Tag string `json:"tag"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return "", err
	}
	tag := strings.TrimSpace(manifest.Tag)
	if _, ok := parseVersion(tag); !ok || !strings.HasPrefix(tag, "v") {
		return "", errors.New("некорректный тег в latest.json")
	}
	return tag, nil
}

func (u *updater) check(ctx context.Context) (UpdateState, error) {
	if _, ok := parseVersion(appVersion); !ok {
		return u.snapshot(), nil
	}
	u.mu.Lock()
	if u.state.Checking || u.state.Downloading {
		st := u.state
		u.mu.Unlock()
		return st, nil
	}
	u.state.Checking = true
	manual, current := u.state.Manual, u.state.Current
	u.mu.Unlock()

	tag, activeBase, err := u.latestTagWithMirror(ctx)
	available := err == nil && versionNewer(tag, current)
	if available && manual {
		available, err = u.macArchiveAvailable(ctx, tag)
	}
	if err == nil {
		u.mu.Lock()
		u.activeMirror = activeBase
		u.mu.Unlock()
	}
	st := u.change(func(s *UpdateState) {
		s.Checking = false
		if manual {
			s.Available = available && err == nil
		}
		if err != nil {
			return
		}
		s.Error = ""
		s.CheckedAt = time.Now().Format(time.RFC3339)
		s.Latest = strings.TrimPrefix(tag, "v")
		s.Available = available
		s.URL = activeBase + "/tag/" + tag
	})
	if err != nil {
		return st, fmt.Errorf("не удалось проверить обновления: %w", err)
	}
	return st, nil
}

func (u *updater) macArchiveURL(tag string) string {
	return strings.TrimRight(u.releases, "/") + "/download/" + tag + "/" + updateAssetMac
}

func (u *updater) macArchiveAvailable(ctx context.Context, tag string) (bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, u.macArchiveURL(tag), nil)
	if err != nil {
		return false, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("архив macOS: HTTP %s", resp.Status)
	}
}

func (u *updater) macUpdateURL() (string, error) {
	st := u.snapshot()
	if !st.Available || st.Checking {
		return "", errors.New("нет доступного обновления macOS")
	}
	return u.macArchiveURL("v" + st.Latest), nil
}

func (u *updater) loop(ctx context.Context) {
	timer := time.NewTimer(updateFirstCheck)
	defer timer.Stop()
	announced := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if st, err := u.check(ctx); err == nil && st.Available && st.Latest != announced {
			// Об одной версии говорим один раз, а не каждые две минуты.
			announced = st.Latest
			if u.announce != nil {
				u.announce(st.Latest)
			}
		}
		timer.Reset(updateInterval)
	}
}

func (u *updater) expectedSum(ctx context.Context, tag string) (string, error) {
	return u.expectedSumFrom(ctx, u.releases, tag)
}

func (u *updater) expectedSumFrom(ctx context.Context, releasesBase, tag string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(releasesBase, "/")+"/download/"+tag+"/"+updateAsset+".sha256", nil)
	if err != nil {
		return "", err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("контрольная сумма: GitHub ответил %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 || len(fields[0]) != sha256.Size*2 {
		return "", errors.New("контрольная сумма релиза не читается")
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return "", errors.New("контрольная сумма релиза не читается")
	}
	return strings.ToLower(fields[0]), nil
}

func (u *updater) fetchSignature(ctx context.Context, tag string) ([]byte, error) {
	return u.fetchSignatureFrom(ctx, u.releases, tag)
}

func (u *updater) fetchSignatureFrom(ctx context.Context, releasesBase, tag string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(releasesBase, "/")+"/download/"+tag+"/"+updateAsset+".sig", nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("подпись обновления: GitHub ответил %s", resp.Status)
	}
	sig, err := io.ReadAll(io.LimitReader(resp.Body, ed25519.SignatureSize+1))
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, errors.New("неверный размер подписи обновления")
	}
	return sig, nil
}

func verifyUpdateSignature(publicKey, tag, digest string, sig []byte) error {
	key, err := hex.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("неверный публичный ключ обновлений")
	}
	if !ed25519.Verify(key, updatesign.Message(tag, digest), sig) {
		return errors.New("подпись обновления недействительна")
	}
	return nil
}

// download пишет Evasion.exe релиза в dst, перебирая зеркала и проверяя
// SHA-256 и Ed25519-подпись на каждом зеркале.
func (u *updater) download(ctx context.Context, tag, dst string) error {
	bases := u.releaseBases(true)
	var lastErr error
	for _, base := range bases {
		err := u.downloadFrom(ctx, base, tag, dst)
		if err == nil {
			u.mu.Lock()
			u.activeMirror = base
			u.mu.Unlock()
			return nil
		}
		lastErr = err
		u.change(func(s *UpdateState) { s.Progress = 0 })
	}
	if lastErr == nil {
		return errors.New("нет доступных зеркал обновлений")
	}
	return lastErr
}

func (u *updater) downloadFrom(ctx context.Context, releasesBase, tag, dst string) error {
	ctx, cancel := context.WithTimeout(ctx, updateDownloadTimeout)
	defer cancel()
	want, err := u.expectedSumFrom(ctx, releasesBase, tag)
	if err != nil {
		return err
	}
	sig, err := u.fetchSignatureFrom(ctx, releasesBase, tag)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(releasesBase, "/")+"/download/"+tag+"/"+updateAsset, nil)
	if err != nil {
		return err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub ответил %s", resp.Status)
	}
	if resp.ContentLength > maxUpdateSize {
		return errors.New("файл обновления слишком велик")
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	sum := sha256.New()
	buf := make([]byte, 256<<10)
	var done int64
	last := -1
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if done+int64(n) > maxUpdateSize {
				err = errors.New("файл обновления слишком велик")
				break
			}
			if _, err = f.Write(buf[:n]); err != nil {
				break
			}
			sum.Write(buf[:n])
			done += int64(n)
			if resp.ContentLength > 0 {
				if pct := int(done * 100 / resp.ContentLength); pct != last {
					last = pct
					u.change(func(s *UpdateState) { s.Progress = pct })
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			err = rerr
			break
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		digest := hex.EncodeToString(sum.Sum(nil))
		if digest != want {
			err = errors.New("скачанный файл повреждён: контрольная сумма не совпала")
		} else {
			err = verifyUpdateSignature(u.publicKey, tag, digest, sig)
		}
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// install скачивает новую версию, ставит её на место текущего Evasion.exe и
// запускает наблюдатель из предыдущей версии (.old).
func (u *updater) install(ctx context.Context, relaunchArgs []string) error {
	u.mu.Lock()
	if u.state.Downloading {
		u.mu.Unlock()
		return errors.New("обновление уже устанавливается")
	}
	if !u.state.Available {
		u.mu.Unlock()
		return errors.New("новой версии нет")
	}
	tag := "v" + u.state.Latest
	u.state.Downloading, u.state.Progress, u.state.Error = true, 0, ""
	u.mu.Unlock()

	err := u.replace(ctx, tag, relaunchArgs)
	// A successful launch leaves installation locked until the caller exits.
	if err != nil {
		u.change(func(s *UpdateState) {
			s.Downloading = false
			s.Error = err.Error()
		})
	}
	return err
}

func (u *updater) replace(ctx context.Context, tag string, relaunchArgs []string) error {
	exe, err := u.exePath()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(filepath.Dir(exe), updateDirPrefix)
	if err != nil {
		return err
	}
	watching := false
	defer func() {
		if !watching {
			cleanUpdateDir(dir)
		}
	}()
	fresh, old := filepath.Join(dir, "download.exe"), exe+".old"
	if err := u.download(ctx, tag, fresh); err != nil {
		return fmt.Errorf("не удалось скачать обновление: %w", err)
	}
	if err := os.Remove(old + updateVerifiedSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("не удалось заменить %s: %w", exe, err)
	}
	if err := os.Rename(fresh, exe); err != nil {
		return rollbackUpdate(old, exe, fmt.Errorf("не удалось заменить %s: %w", exe, err))
	}
	args := append([]string{updateWatchFlag, updatedFromFlag + strconv.Itoa(os.Getpid()),
		updateReadyFlag + filepath.Base(dir) + ":" + strings.TrimPrefix(tag, "v")}, relaunchArgs...)
	if err := u.launch(old, args...); err != nil {
		return rollbackUpdate(old, exe, fmt.Errorf("не удалось запустить наблюдатель обновления: %w", err))
	}
	watching = true
	return nil
}

func rollbackUpdate(old, exe string, cause error) error {
	if err := os.Rename(old, exe); err != nil {
		return errors.Join(cause, fmt.Errorf("не удалось восстановить %s из %s: %w", exe, old, err))
	}
	return cause
}

// waitForPreviousCopy ждёт выхода старой копии до проверки блокировки одного экземпляра.
func waitForPreviousCopy(args []string) bool {
	for _, arg := range args {
		value, ok := strings.CutPrefix(arg, updatedFromFlag)
		if !ok {
			continue
		}
		pid, err := strconv.ParseInt(value, 10, 32)
		if err != nil || pid <= 0 || int(pid) == os.Getpid() {
			return false
		}
		for deadline := time.Now().Add(oldCopyExitWait); pidAlive(int(pid)); {
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(200 * time.Millisecond)
		}
		return true
	}
	return true
}

func (a *App) startUpdater(ctx context.Context) {
	a.updates.announce = a.notifyUpdate
	go a.updates.loop(ctx)
}

// GetUpdate — последнее известное состояние обновления.
func (a *App) GetUpdate() UpdateState { return a.updates.snapshot() }

// CheckUpdate проверяет GitHub сейчас (кнопка в «Настройках»).
func (a *App) CheckUpdate() (UpdateState, error) { return a.updates.check(context.Background()) }

// resumeState — что было включено до обновления; новая копия получает это
// в --resume= и включает обратно с теми же параметрами.
type resumeState struct {
	Engine  bool         `json:"engine"`
	Games   bool         `json:"games"`
	Options StartOptions `json:"options"`
}

func (r resumeState) arg() string {
	b, _ := json.Marshal(r)
	return resumeFlag + base64.RawURLEncoding.EncodeToString(b)
}

func parseResume(args []string) (resumeState, bool) {
	for _, arg := range args {
		if !strings.HasPrefix(arg, resumeFlag) {
			continue
		}
		var r resumeState
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(arg, resumeFlag))
		if err != nil || json.Unmarshal(b, &r) != nil || r.Options.validate() != nil {
			return resumeState{}, false
		}
		return r, r.Engine || r.Games
	}
	return resumeState{}, false
}

func (a *App) resumeAfterUpdate(ctx, engineCtx context.Context, r resumeState) {
	if r.Engine && engineCtx.Err() == nil {
		a.connectAtLogin(engineCtx, &r.Options)
	}
	if r.Games && ctx.Err() == nil {
		if err := a.ApplyGameFilter(r.Options); err != nil {
			a.engine.consumeLogLine("Игровой фильтр после обновления не включён: " + err.Error())
		}
	}
}

// InstallUpdate ставит найденную версию и перезапускает Evasion. Всё, что
// было включено (обход, игровой фильтр), новая копия включит снова.
func (a *App) InstallUpdate() error {
	if runtime.GOOS == "darwin" {
		// Приложение на macOS — пакет .app без Ed25519-подписи в релизе,
		// поэтому всегда открываем официальную страницу GitHub Releases, а не зеркало.
		archive, err := a.updates.macUpdateURL()
		if err != nil {
			return err
		}
		return openPath(archive)
	}
	engine := a.engine.snapshot()
	games := a.games.snapshot().Phase
	r := resumeState{
		Engine:  engine.Phase == phaseRunning || engine.Phase == phaseStarting,
		Games:   a.gameArmed.Load() || games == phaseRunning || games == phaseStarting,
		Options: engine.Options,
	}
	if !r.Engine {
		r.Options = defaultLaunchSettings().Options
		a.settingsMu.Lock()
		if s, err := readLaunchSettings(launchSettingsPath()); err == nil {
			r.Options = s.Options
		}
		a.settingsMu.Unlock()
	}
	var args []string
	if r.Engine || r.Games {
		args = append(args, r.arg())
	}
	if err := a.updates.install(context.Background(), args); err != nil {
		return err
	}
	a.ExitApplication()
	return nil
}
