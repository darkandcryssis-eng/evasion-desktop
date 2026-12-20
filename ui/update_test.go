package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/updatesign"
)

func TestVersionNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v0.1.2", "0.1.1", true},
		{"v0.1.10", "0.1.9", true},
		{"v0.2.0", "0.1.99", true},
		{"v0.1.1", "0.1.1", false},
		{"v0.1.0", "0.1.1", false},
		{"v0.1.2", "dev", false},
		{"latest", "0.1.1", false},
	}
	for _, c := range cases {
		if got := versionNewer(c.latest, c.current); got != c.want {
			t.Errorf("versionNewer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

var testUpdateKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

func signTestUpdate(key ed25519.PrivateKey, tag string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return ed25519.Sign(key, updatesign.Message(tag, hex.EncodeToString(sum[:])))
}

func releaseServer(t *testing.T, tag string, body []byte, sum string) *httptest.Server {
	t.Helper()
	return releaseServerWithSignature(t, tag, body, sum, signTestUpdate(testUpdateKey, tag, body))
}

func releaseServerWithSignature(t *testing.T, tag string, body []byte, sum string, sig []byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/releases/tag/"+tag, http.StatusFound)
	})
	mux.HandleFunc("/releases/tag/"+tag, func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/releases/download/"+tag+"/Evasion.exe", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	mux.HandleFunc("/releases/download/"+tag+"/Evasion.exe.sha256", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sum + "  Evasion.exe\n"))
	})
	if sig != nil {
		mux.HandleFunc("/releases/download/"+tag+"/Evasion.exe.sig", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(sig)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testUpdater(t *testing.T, srv *httptest.Server, exe string, launched *[]string) *updater {
	t.Helper()
	old := appVersion
	appVersion = "0.1.1"
	t.Cleanup(func() { appVersion = old })
	u := newUpdater()
	u.state.Manual = false
	u.releases = srv.URL + "/releases"
	u.publicKey = hex.EncodeToString(testUpdateKey.Public().(ed25519.PublicKey))
	u.exePath = func() (string, error) { return exe, nil }
	u.launch = func(exe string, args ...string) error { *launched = append([]string{exe}, args...); return nil }
	return u
}

func TestUpdateInstallReplacesExecutable(t *testing.T) {
	fresh := []byte("new build")
	sum := sha256.Sum256(fresh)
	srv := releaseServer(t, "v0.1.2", fresh, hex.EncodeToString(sum[:]))
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	if err := os.WriteFile(exe, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := exe + ".old" + updateVerifiedSuffix
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var launched []string
	u := testUpdater(t, srv, exe, &launched)

	st, err := u.check(context.Background())
	if err != nil || !st.Available || st.Latest != "0.1.2" {
		t.Fatalf("check = %+v, %v", st, err)
	}
	if err := u.install(context.Background(), []string{resumeFlag + "x"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new build" {
		t.Fatalf("exe = %q", b)
	}
	if b, _ := os.ReadFile(exe + ".old"); string(b) != "old build" {
		t.Fatalf("old = %q", b)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new backup inherited a previous verification marker: %v", err)
	}
	if len(launched) != 5 || launched[0] != exe+".old" || launched[1] != updateWatchFlag ||
		!strings.HasPrefix(launched[2], updatedFromFlag) || updateReadyDir(exe, launched[3:], "0.1.2") == "" || launched[4] != resumeFlag+"x" {
		t.Fatalf("launched = %v", launched)
	}
}

func TestUpdateInstallRejectsBadChecksum(t *testing.T) {
	srv := releaseServer(t, "v0.1.2", []byte("tampered"), strings.Repeat("0", 64))
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	if err := os.WriteFile(exe, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	var launched []string
	u := testUpdater(t, srv, exe, &launched)
	if _, err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := u.install(context.Background(), nil); err == nil {
		t.Fatal("install accepted a file with a wrong checksum")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old build" {
		t.Fatalf("exe = %q", b)
	}
	stages, err := filepath.Glob(filepath.Join(filepath.Dir(exe), updateDirPrefix+"*"))
	if err != nil || len(stages) != 0 || launched != nil {
		t.Fatalf("leftovers: launched=%v", launched)
	}
	if st := u.snapshot(); st.Downloading || st.Error == "" {
		t.Fatalf("state = %+v", st)
	}
}

func TestUpdateInstallRejectsUntrustedSignature(t *testing.T) {
	const tag = "v0.1.2"
	body := []byte("replacement with a matching checksum")
	sum := sha256.Sum256(body)
	wrongSeed := [ed25519.SeedSize]byte{1}
	for _, tc := range []struct {
		name string
		sig  []byte
		want string
	}{
		{"missing", nil, "404"},
		{"oversized", make([]byte, ed25519.SignatureSize+1), "неверный размер подписи"},
		{"different asset", signTestUpdate(testUpdateKey, tag, []byte("another build")), "подпись обновления недействительна"},
		{"wrong key", signTestUpdate(ed25519.NewKeyFromSeed(wrongSeed[:]), tag, body), "подпись обновления недействительна"},
		{"older tag", signTestUpdate(testUpdateKey, "v0.1.0", body), "подпись обновления недействительна"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := releaseServerWithSignature(t, tag, body, hex.EncodeToString(sum[:]), tc.sig)
			exe := filepath.Join(t.TempDir(), "Evasion.exe")
			if err := os.WriteFile(exe, []byte("old build"), 0o755); err != nil {
				t.Fatal(err)
			}
			var launched []string
			u := testUpdater(t, srv, exe, &launched)
			if _, err := u.check(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := u.install(context.Background(), nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install error = %v, want %q", err, tc.want)
			}
			if b, err := os.ReadFile(exe); err != nil || string(b) != "old build" {
				t.Fatalf("exe = %q, %v", b, err)
			}
			if files, err := os.ReadDir(filepath.Dir(exe)); err != nil || len(files) != 1 || launched != nil {
				t.Fatalf("rejected update left files or launched: %v, %v, %v", files, launched, err)
			}
		})
	}
}

func TestUpdateRejectsInsecureRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed an insecure redirect")
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/releases/tag/v0.1.2", http.StatusFound)
	}))
	defer source.Close()
	client := source.Client()
	client.CheckRedirect = checkUpdateRedirect
	if _, err := client.Head(source.URL); err == nil {
		t.Fatal("accepted an HTTPS-to-HTTP redirect")
	}
}

func TestUpdateRedirectOnlyAllowsReleaseHosts(t *testing.T) {
	download := "https://github.com/owner/repo/releases/download/v0.1.2/Evasion.exe"
	latest := "https://github.com/owner/repo/releases/latest"
	request := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	for _, tt := range []struct {
		from, to string
		allowed  bool
	}{
		{latest, "https://github.com/owner/repo/releases/tag/v0.1.2", true},
		{download, "https://release-assets.githubusercontent.com/file", true},
		{latest, "https://release-assets.githubusercontent.com/file", false},
		{download, "https://example.test/file", false},
	} {
		if err := checkUpdateRedirect(request(tt.to), []*http.Request{request(tt.from)}); (err == nil) != tt.allowed {
			t.Errorf("%s -> %s: %v", tt.from, tt.to, err)
		}
	}
}

func TestUpdateReadinessIsBoundToVersionAndStage(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	dir, err := os.MkdirTemp(filepath.Dir(exe), updateDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{updateReadyFlag + filepath.Base(dir) + ":0.1.2"}
	if got := updateReadyDir(exe, args, "0.1.2"); got != dir {
		t.Fatalf("ready directory = %q, want %q", got, dir)
	}
	if got := updateReadyDir(exe, args, "0.1.1"); got != "" {
		t.Fatalf("wrong version acknowledged %q", got)
	}
	if got := updateReadyDir(exe, []string{updateReadyFlag + updateDirPrefix + "1/../other:0.1.2"}, "0.1.2"); got != "" {
		t.Fatalf("accepted a path instead of a stage name: %q", got)
	}
}

func TestWaitForUpdateWindow(t *testing.T) {
	t.Run("crashed before rendering", func(t *testing.T) {
		exited := make(chan error, 1)
		failure := errors.New("process crashed")
		exited <- failure
		if err := waitForUpdateWindow(t.Context(), t.TempDir(), exited); !errors.Is(err, failure) {
			t.Fatalf("got %v, want %v", err, failure)
		}
	})
	t.Run("forwarded before rendering", func(t *testing.T) {
		exited := make(chan error, 1)
		exited <- nil
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if err := waitForUpdateWindow(ctx, t.TempDir(), exited); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("successful process exit passed as readiness: %v", err)
		}
	})
	t.Run("rendered", func(t *testing.T) {
		dir := t.TempDir()
		if err := signalUpdateReady(dir); err != nil {
			t.Fatal(err)
		}
		if err := waitForUpdateWindow(t.Context(), dir, nil); err != nil {
			t.Fatal(err)
		}
	})
}

func TestUpdateMarkerRequiresVerifiedEngineReadiness(t *testing.T) {
	dir := t.TempDir()
	started := `{"version":1,"type":"interception_ready","info":{"filter":"false"}}`
	if confirmUpdateProbe(t.Context(), dir, []byte(started)) {
		t.Fatal("confirmed without connectivity")
	}
	if _, err := os.Stat(filepath.Join(dir, "ready")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("readiness marker exists before connectivity: %v", err)
	}
	online := `{"version":1,"type":"connectivity_ready"}`
	if !confirmUpdateProbe(t.Context(), dir, []byte(started+"\n"+online)) {
		t.Fatal("did not confirm with both readiness signals")
	}
	if info, err := os.Stat(filepath.Join(dir, "ready")); err != nil || !info.IsDir() {
		t.Fatalf("missing readiness marker: %v", err)
	}
}

func TestUpdateCandidateExitBeforeReadiness(t *testing.T) {
	a := NewApp()
	if err := a.updateExitError(); err != nil {
		t.Fatalf("normal or forwarded exit: %v", err)
	}
	a.updatePending.Store(true)
	exited := make(chan error, 1)
	exited <- a.updateExitError()
	if err := waitForUpdateWindow(t.Context(), t.TempDir(), exited); !errors.Is(err, errUpdateExitedBeforeReady) {
		t.Fatalf("candidate exit did not request rollback: %v", err)
	}
	a.updatePending.Store(false)
	if err := a.updateExitError(); err != nil {
		t.Fatalf("verified candidate exit: %v", err)
	}
}

func TestUpdateFallbackRestoresAndRelaunchesOldBuild(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	old := exe + ".old"
	for path, contents := range map[string]string{exe: "new build", old: "old build"} {
		if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	launched := false
	failure := errors.New("process crashed")
	err := finishWatchedUpdate(old, exe, []string{"--resume=state"}, failure, func(path string, args ...string) error {
		launched = true
		if path != exe || strings.Join(args, " ") != "--update-rolled-back --resume=state" {
			t.Fatalf("launch %q %q", path, args)
		}
		return nil
	})
	content, readErr := os.ReadFile(exe)
	if !errors.Is(err, failure) || readErr != nil || string(content) != "old build" || !launched {
		t.Fatalf("fallback: %v, read %q (%v), launched=%t", err, content, readErr, launched)
	}
}

func TestUpdateFallbackKeepsBackupWhenExitWasForwarded(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	old := exe + ".old"
	for path, contents := range map[string]string{exe: "new build", old: "old build"} {
		if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	err := finishWatchedUpdate(old, exe, nil, errUpdateUnconfirmed, func(string, ...string) error {
		t.Fatal("did not verify that the candidate can safely be replaced")
		return nil
	})
	if !errors.Is(err, errUpdateUnconfirmed) {
		t.Fatalf("fallback error: %v", err)
	}
	for path, want := range map[string]string{exe: "new build", old: "old build"} {
		if b, err := os.ReadFile(path); err != nil || string(b) != want {
			t.Errorf("%s = %q (%v), want %q", path, b, err, want)
		}
	}
}

func TestVerifiedUpdateBackupIsRemovedWhenUnlocked(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	old := exe + ".old"
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(old, "busy")
	if err := os.WriteFile(locked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cleanVerifiedUpdateBackup(exe)
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("unverified backup removed: %v", err)
	}
	if err := finishWatchedUpdate(old, exe, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(locked); err != nil {
		t.Fatal(err)
	}
	cleanVerifiedUpdateBackup(exe)
	for _, p := range []string{old, old + updateVerifiedSuffix} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains: %v", p, err)
		}
	}
}

func TestUpdateInstallRejectsOverlappingInstall(t *testing.T) {
	fresh := []byte("new build")
	sum := sha256.Sum256(fresh)
	srv := releaseServer(t, "v0.1.2", fresh, hex.EncodeToString(sum[:]))
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	if err := os.WriteFile(exe, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := testUpdater(t, srv, exe, nil)
	if _, err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	launching, release := make(chan struct{}), make(chan struct{})
	u.launch = func(string, ...string) error {
		close(launching)
		<-release
		return nil
	}
	result := make(chan error, 1)
	go func() { result <- u.install(context.Background(), nil) }()
	select {
	case <-launching:
	case err := <-result:
		t.Fatalf("first install did not launch: %v", err)
	}
	overlapErr := u.install(context.Background(), nil)
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if overlapErr == nil || u.install(context.Background(), nil) == nil {
		t.Fatal("a second install reported success")
	}
}

func TestUpdateInstallRollsBackFailedLaunch(t *testing.T) {
	fresh := []byte("new build")
	sum := sha256.Sum256(fresh)
	srv := releaseServer(t, "v0.1.2", fresh, hex.EncodeToString(sum[:]))
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	if err := os.WriteFile(exe, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := testUpdater(t, srv, exe, nil)
	failure := errors.New("launch failed")
	u.launch = func(string, ...string) error { return failure }
	if _, err := u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := u.install(context.Background(), nil); !errors.Is(err, failure) {
		t.Fatalf("install error = %v, want %v", err, failure)
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "old build" {
		t.Fatalf("exe = %q, %v", b, err)
	}
	if u.snapshot().Downloading {
		t.Fatal("failed install still marked as downloading")
	}
}

func TestUpdateCheckSkipsDevBuild(t *testing.T) {
	u := newUpdater()
	u.releases = "http://127.0.0.1:1/releases"
	st, err := u.check(context.Background())
	if err != nil || st.Available {
		t.Fatalf("check = %+v, %v", st, err)
	}
}

func TestMacUpdateRequiresArchiveForExactRelease(t *testing.T) {
	old := appVersion
	appVersion = "0.1.1"
	t.Cleanup(func() { appVersion = old })
	archivePath := "/releases/download/v0.1.2/" + updateAssetMac
	var published atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/releases/latest":
			http.Redirect(w, req, "/releases/tag/v0.1.2", http.StatusFound)
		case "/releases/tag/v0.1.2", "/releases/download/v0.1.1/" + updateAssetMac:
		case archivePath:
			if !published.Load() {
				http.NotFound(w, req)
			}
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	u := newUpdater()
	u.releases = srv.URL + "/releases"
	u.state.Manual = true
	if st, err := u.check(t.Context()); err != nil || st.Available {
		t.Fatalf("missing archive: state = %+v, err = %v", st, err)
	}
	if _, err := u.macUpdateURL(); err == nil {
		t.Fatal("installer allowed an update before its archive was published")
	}
	published.Store(true)
	if st, err := u.check(t.Context()); err != nil || !st.Available || st.Latest != "0.1.2" {
		t.Fatalf("published archive: state = %+v, err = %v", st, err)
	}
	if got, err := u.macUpdateURL(); err != nil || got != srv.URL+archivePath {
		t.Fatalf("installer URL = %q, err = %v", got, err)
	}
}

func TestResumeStateRoundTrip(t *testing.T) {
	want := resumeState{Engine: true, Games: true, Options: StartOptions{Voice: "ttl", Quic: "off", Boost: true}}
	got, ok := parseResume([]string{"--updated-from=1", want.arg()})
	if !ok || got != want {
		t.Fatalf("parseResume = %+v, %v", got, ok)
	}
	if _, ok := parseResume([]string{resumeFlag + "%%%"}); ok {
		t.Fatal("parseResume accepted garbage")
	}
	if _, ok := parseResume([]string{"--autostart"}); ok {
		t.Fatal("parseResume fired without the flag")
	}
}

func TestUpdateLoopAnnouncesNewVersion(t *testing.T) {
	old, oldFirst := appVersion, updateFirstCheck
	appVersion, updateFirstCheck = "0.1.1", time.Millisecond
	defer func() { appVersion, updateFirstCheck = old, oldFirst }()
	checks := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/latest" {
			http.Redirect(w, r, "/releases/tag/v0.1.2", http.StatusFound)
			return
		}
		checks <- struct{}{}
	}))
	defer srv.Close()
	u := newUpdater()
	u.releases = srv.URL + "/releases"
	u.state.Manual = false
	var mu sync.Mutex
	var got []string
	u.announce = func(v string) { mu.Lock(); got = append(got, v); mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go u.loop(ctx)
	<-checks
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "0.1.2" {
		t.Fatalf("announced %v, want [0.1.2]", got)
	}
}

func TestUpdateBackupRemovedAfterWatcherConfirms(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Evasion.exe")
	old := exe + ".old"
	if err := os.WriteFile(old, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		removeUpdateBackupLater(exe, 5*time.Millisecond, 5*time.Second)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("backup removed before the watcher confirmed the update: %v", err)
	}
	if err := os.WriteFile(old+updateVerifiedSuffix, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not finish")
	}
	for _, p := range []string{old, old + updateVerifiedSuffix} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains: %v", p, err)
		}
	}
}

func TestUpdaterMultiMirrorFallbackAndEd25519Verification(t *testing.T) {
	oldVer := appVersion
	appVersion = "0.1.5"
	defer func() { appVersion = oldVer }()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	payload := []byte("signed-evasion-binary-v0.1.6")
	sumBytes := sha256.Sum256(payload)
	digest := hex.EncodeToString(sumBytes[:])
	tag := "v0.1.6"
	goodSig := ed25519.Sign(priv, updatesign.Message(tag, digest))

	// Primary mirror: down on /latest, and serves a forged binary/signature on download.
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest", "/releases/latest.json":
			http.Error(w, "primary unavailable", http.StatusBadGateway)
		case "/releases/download/" + tag + "/" + updateAsset + ".sha256":
			_, _ = w.Write([]byte(digest + "  " + updateAsset + "\n"))
		case "/releases/download/" + tag + "/" + updateAsset + ".sig":
			badSig := make([]byte, ed25519.SignatureSize)
			_, _ = w.Write(badSig)
		case "/releases/download/" + tag + "/" + updateAsset:
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer primary.Close()

	// Secondary mirror: serves static latest.json manifest and valid Ed25519-signed release.
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			_, _ = w.Write([]byte(`{"tag":"` + tag + `"}`))
		case "/releases/download/" + tag + "/" + updateAsset + ".sha256":
			_, _ = w.Write([]byte(digest + "  " + updateAsset + "\n"))
		case "/releases/download/" + tag + "/" + updateAsset + ".sig":
			_, _ = w.Write(goodSig)
		case "/releases/download/" + tag + "/" + updateAsset:
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	u := newUpdater()
	u.state.Manual = false
	u.state.Current = appVersion
	u.releases = primary.URL + "/releases"
	u.mirrors = []string{mirror.URL + "/releases"}
	u.publicKey = pubHex

	// Check falls back from failing primary to static mirror.
	st, err := u.check(context.Background())
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if !st.Available || st.Latest != "0.1.6" {
		t.Fatalf("check state = %+v, want available 0.1.6", st)
	}

	// Reset activeMirror to force download to try primary (forged sig) first,
	// reject it, and fall back to mirror (valid Ed25519 sig).
	u.activeMirror = ""
	dst := filepath.Join(t.TempDir(), "Evasion.exe.new")
	if err := u.download(context.Background(), tag, dst); err != nil {
		t.Fatalf("download failed to fall back across mirrors: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded payload = %q, %v", got, err)
	}

	// If all mirrors serve forged signatures, download must fail and leave no file.
	u2 := newUpdater()
	u2.releases = primary.URL + "/releases"
	u2.mirrors = nil
	u2.publicKey = pubHex
	dst2 := filepath.Join(t.TempDir(), "Evasion.exe.forged")
	if err := u2.download(context.Background(), tag, dst2); err == nil {
		t.Fatal("forged signature accepted")
	}
	if _, err := os.Stat(dst2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("forged file left on disk: %v", err)
	}
}

func TestUpdaterRecoveredPrimaryOverridesStaleBackup(t *testing.T) {
	oldVer := appVersion
	appVersion = "0.1.5"
	defer func() { appVersion = oldVer }()

	var primaryUp bool
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !primaryUp {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/releases/latest" {
			http.Redirect(w, r, "/releases/tag/v0.1.7", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer primary.Close()

	staleBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/latest.json" {
			_, _ = w.Write([]byte(`{"tag":"v0.1.6"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer staleBackup.Close()

	u := newUpdater()
	u.state.Manual = false
	u.state.Current = appVersion
	u.releases = primary.URL + "/releases"
	u.mirrors = []string{staleBackup.URL + "/releases"}

	// First check fails over to backup (v0.1.6).
	st, err := u.check(context.Background())
	if err != nil || st.Latest != "0.1.6" {
		t.Fatalf("failover check = %+v, %v; want 0.1.6", st, err)
	}

	// Primary recovers with v0.1.7; next check must see v0.1.7 instead of sticking on stale backup.
	primaryUp = true
	st, err = u.check(context.Background())
	if err != nil || st.Latest != "0.1.7" {
		t.Fatalf("recovered check = %+v, %v; want 0.1.7", st, err)
	}
}
