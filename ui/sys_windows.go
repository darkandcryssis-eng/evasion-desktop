//go:build windows

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	engineJobOnce   sync.Once
	engineJobHandle windows.Handle
)

// engineJob создаёт системный Job Object с флагом KILL_ON_JOB_CLOSE: если
// оболочка Evasion.exe упадёт или будет принудительно снята, Windows сама
// завершит все привязанные подпроцессы движка и освободит их дескрипторы WinDivert.
func engineJob() windows.Handle {
	engineJobOnce.Do(func() {
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
			BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
				LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
			},
		}
		if _, err := windows.SetInformationJobObject(
			job,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
		); err != nil {
			_ = windows.CloseHandle(job)
			return
		}
		engineJobHandle = job
	})
	return engineJobHandle
}

func assignEngineJob(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	job := engineJob()
	if job == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.AssignProcessToJobObject(job, h)
}

type engineProcessJob struct {
	mu     sync.Mutex
	handle windows.Handle
}

// startEngineProcessJob создаёт отдельный Job Object для процесса движка с
// KILL_ON_JOB_CLOSE: принудительная остановка завершает всё дерево потомков
// вместе с унаследованными пайпами.
func startEngineProcessJob(cmd *exec.Cmd) *engineProcessJob {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		assignEngineJob(cmd)
		return nil
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		assignEngineJob(cmd)
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		_ = windows.CloseHandle(job)
		assignEngineJob(cmd)
		return nil
	}
	return &engineProcessJob{handle: job}
}

func (j *engineProcessJob) terminate() {
	if j == nil {
		return
	}
	j.mu.Lock()
	h := j.handle
	j.mu.Unlock()
	if h != 0 {
		_ = windows.TerminateJobObject(h, 1)
	}
}

func (j *engineProcessJob) close() {
	if j == nil {
		return
	}
	j.mu.Lock()
	h := j.handle
	j.handle = 0
	j.mu.Unlock()
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
}

// hideConsole запускает консольный evasion.exe без окна консоли: оболочка —
// GUI-приложение, вывод движка она читает через пайпы.
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}

// isElevated — запущена ли оболочка с правами администратора. Манифест
// требует их (requireAdministrator), но в режиме `wails dev` их может не быть.
func isElevated() (elevated bool, checked bool) {
	return windows.GetCurrentProcessToken().IsElevated(), true
}

func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	hideConsole(cmd)
	return cmd.Run()
}

// beforeEngineStart повторяет подготовку scripts\start-discord.bat: снимает
// оставшееся от старых экспериментов правило брандмауэра на RTC-порты.
func beforeEngineStart() {
	_ = runHidden("netsh", "advfirewall", "firewall", "delete", "rule", "name=movok-discord-bad-rtc")
}

func processRunning(image string) bool {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), image) {
			return true
		}
	}
	return false
}

// Only retire an orphan of this installation's embedded engine.
func killStrayEngine(expected string) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == uint32(os.Getpid()) || !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), payloadEngine) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, entry.ProcessID)
		if err != nil {
			continue
		}
		if image, err := processHandleImage(h); err == nil && sameEngineImage(image, expected) {
			if windows.TerminateProcess(h, 0) == nil {
				_, _ = windows.WaitForSingleObject(h, 5000)
			}
		}
		windows.CloseHandle(h)
	}
}

func processHandleImage(h windows.Handle) (string, error) {
	var buffer [32768]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(h, 0, &buffer[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buffer[:size]), nil
}

func sameEngineImage(actual, expected string) bool {
	a, err := os.Stat(actual)
	if err != nil || a.IsDir() {
		return false
	}
	b, err := os.Stat(expected)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return strings.EqualFold(filepath.Clean(actual), filepath.Clean(expected))
		}
		return false
	}
	return !b.IsDir() && os.SameFile(a, b)
}

// restartDiscord закрывает Discord и запускает последнюю установленную версию
// с выключенным DoH. Прокси используется при нерабочем прямом API либо всегда,
// если force: маршрут по умолчанию занят сторонним VPN, прокси ведёт мимо него.
func restartDiscord(proxyAddress string, force bool) (discordStartResult, error) {
	root := filepath.Join(os.Getenv("LOCALAPPDATA"), "Discord")
	dirs, _ := filepath.Glob(filepath.Join(root, "app-*"))
	var candidates []string
	for _, d := range dirs {
		if st, err := os.Stat(filepath.Join(d, "Discord.exe")); err == nil && !st.IsDir() {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		return discordStartResult{}, fmt.Errorf("Discord.exe не найден в %s\\app-*", root)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return versionLess(filepath.Base(candidates[j]), filepath.Base(candidates[i]))
	})
	dir := candidates[0]
	useTunnel := proxyAddress != "" && (force || !discordDirectHealthy())
	args := []string{"--disable-features=DnsOverHttps"}
	if useTunnel {
		args = append(args, "--proxy-server=http://"+proxyAddress)
	}

	_ = runHidden("taskkill", "/F", "/IM", "Discord.exe", "/T")
	// Новый экземпляр уступит старому, пока тот жив: ждём выхода, но не дольше секунды.
	for deadline := time.Now().Add(time.Second); processRunning("Discord.exe") && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}

	cmd := exec.Command(filepath.Join(dir, "Discord.exe"), args...)
	cmd.Dir = dir
	if useTunnel {
		// Модуль обновления Discord ходит в сеть своим стеком и ключ
		// --proxy-server не видит; прокси ему передаётся через окружение.
		cmd.Env = append(os.Environ(), "HTTPS_PROXY=http://"+proxyAddress, "https_proxy=http://"+proxyAddress)
	}
	if err := cmd.Start(); err != nil {
		return discordStartResult{}, fmt.Errorf("не удалось запустить Discord: %w", err)
	}
	_ = cmd.Process.Release()
	return discordStartResult{Version: filepath.Base(dir), Tunnel: useTunnel}, nil
}

// discordDirectURLs — без прокси Discord запускается, только если напрямую
// отвечают и API, и модуль обновления: иначе клиент виснет на «Checking for
// updates», хотя discord.com открывается.
var discordDirectURLs = []string{
	"https://discord.com/api/v10/gateway",
	"https://updates.discord.com/distributions/app/manifests/latest?channel=stable&platform=win&arch=x64",
}

func discordDirectHealthy() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	results := make(chan bool, len(discordDirectURLs))
	for _, target := range discordDirectURLs {
		go func() { results <- discordURLHealthy(ctx, client, target) }()
	}
	healthy := true
	for range discordDirectURLs {
		healthy = <-results && healthy
	}
	return healthy
}

func discordURLHealthy(ctx context.Context, client *http.Client, target string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusOK
}

// versionLess сравнивает имена вида app-1.0.9213 по числам, а не по строке.
func versionLess(a, b string) bool {
	pa := strings.Split(strings.TrimPrefix(a, "app-"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "app-"), ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, ex := strconv.Atoi(pa[i])
		y, ey := strconv.Atoi(pb[i])
		if ex != nil || ey != nil {
			if pa[i] != pb[i] {
				return pa[i] < pb[i]
			}
			continue
		}
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

func hostsFilePath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

// dataDir — папка данных приложения в профиле пользователя:
// %LOCALAPPDATA%\Evasion (напр. C:\Users\Admin\AppData\Local\Evasion). Не на
// рабочем столе и не рядом с exe.
func dataDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local")
	}
	// Не очищаем настройки релиза при первом запуске тестовой версии.
	if strings.Contains(appVersion, "-test.") {
		return filepath.Join(base, "Evasion-Test")
	}
	return filepath.Join(base, "Evasion")
}

// openPath открывает папку в Проводнике. explorer на успехе возвращает код 1 —
// не считаем это ошибкой.
func openPath(path string) error {
	_ = exec.Command("explorer", path).Start()
	return nil
}

func prepareEngine(layout) error { return nil }
