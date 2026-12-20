package rulesbundle

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/strategy"
)

const binaryReleasePublicKey = "95b21520bbe32c7b006d06e5fafc2c35f64803185d6f1a1a4494a09f25b14d6f"

func testKeyPair(seedByte byte) (ed25519.PrivateKey, string) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = seedByte
	priv := ed25519.NewKeyFromSeed(seed)
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	return priv, pubHex
}

func makeTestBundleJSON(t *testing.T, version int, issuedAt time.Time, ttlSeconds int64, extraSNI string) []byte {
	t.Helper()
	b := Bundle{
		SchemaVersion: SchemaVersion,
		Version:       version,
		IssuedAt:      issuedAt.UTC().Format(time.RFC3339),
		TTLSeconds:    ttlSeconds,
		Groups: map[string][]string{
			"video": {"youtube.com", "googlevideo.com"},
		},
		SafeIPs: []SafeIPEntry{
			{Domains: []string{"gateway.discord.gg"}, SafeIPs: []string{"162.159.138.232"}},
		},
		RuGuard: RuGuardRules{
			Zones:    []string{".ru", ".рф"},
			Services: []string{"vk.com", "yandex.com"},
		},
		WARPPools: WARPPools{
			Hosts:         []string{"162.159.192.1"},
			Prefixes:      []string{"162.159.192.0/22"},
			Ports:         []int{2408, 500},
			TelegramPorts: []int{2408},
		},
		StarterStrategies: []StarterStrategy{
			{
				Name:     "split-sni",
				Strategy: json.RawMessage(`{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"fragment","params":{"proto":"tcp","at":"inside_sni","order":"forward"},"left":{"kind":"send"},"right":{"kind":"send"}}}]}`),
			},
		},
		SNICandidates: SNICandidates{
			FakeTLS:          []string{"www.google.com", extraSNI},
			TelegramFronting: []string{"sprinthost.ru", "timeweb.ru"},
		},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRulesPublicKeyIsSeparateFromBinaryReleaseKey(t *testing.T) {
	if RulesPublicKey == binaryReleasePublicKey {
		t.Fatal("RulesPublicKey must be separate from binary release public key")
	}
	decoded, err := hex.DecodeString(RulesPublicKey)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		t.Fatalf("RulesPublicKey must be a valid 32-byte hex Ed25519 key, got %q", RulesPublicKey)
	}
}

func TestDefaultBootstrapValid(t *testing.T) {
	b, err := DefaultBootstrap()
	if err != nil {
		t.Fatalf("DefaultBootstrap failed: %v", err)
	}
	if b.Version < 1 || len(b.Groups) == 0 || len(b.SafeIPs) == 0 ||
		len(b.RuGuard.Zones) == 0 || len(b.RuGuard.Services) == 0 ||
		len(b.WARPPools.Hosts) == 0 || len(b.StarterStrategies) == 0 ||
		len(b.SNICandidates.FakeTLS) == 0 || len(b.SNICandidates.TelegramFronting) == 0 {
		t.Fatalf("bootstrap bundle missing expected sections: %+v", b)
	}
}

func TestVerifySignatureAndTamperRejection(t *testing.T) {
	priv, pubHex := testKeyPair(1)
	otherPriv, _ := testKeyPair(2)
	raw := makeTestBundleJSON(t, 2, time.Now().UTC(), 3600, "www.apple.com")
	sig := ed25519.Sign(priv, Message(raw))

	if err := Verify(raw, sig, pubHex); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] = ' '
	if err := Verify(tampered, sig, pubHex); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	wrongKeySig := ed25519.Sign(otherPriv, Message(raw))
	if err := Verify(raw, wrongKeySig, pubHex); err == nil {
		t.Fatal("signature from wrong key accepted")
	}
	if err := Verify(raw, sig[:10], pubHex); err == nil {
		t.Fatal("truncated signature accepted")
	}
	if err := Verify(raw, sig, binaryReleasePublicKey); err == nil {
		t.Fatal("verified against binary release public key")
	}
}

func TestParseAndValidateRejectsScriptsAndMalformedData(t *testing.T) {
	base := time.Now().UTC().Format(time.RFC3339)
	cases := []struct {
		name string
		raw  string
	}{
		{"unknown_script_field", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"lua":"print(1)"}`},
		{"trailing_json", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600}{}`},
		{"bad_schema", `{"schema_version":99,"version":2,"issued_at":"` + base + `","ttl_seconds":3600}`},
		{"zero_ttl", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":0}`},
		{"bad_domain", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"groups":{"video":["http://evil.com/x"]}}`},
		{"loopback_safe_ip", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"safe_ips":[{"domains":["discord.com"],"safe_ips":["127.0.0.1"]}]}`},
		{"bad_warp_port", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"warp_pools":{"ports":[70000]}}`},
		{"bad_strategy_json", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"starter_strategies":[{"name":"bad","strategy":{"rules":[{"direction":"outbound","trigger":{"match":"unknown_trigger"},"action":{"kind":"send"}}]}} ]}`},
		{"bad_sni", `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"sni_candidates":{"fake_tls":["not a host; rm -rf /"]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate([]byte(tc.raw)); err == nil {
				t.Fatalf("case %s should have been rejected", tc.name)
			}
		})
	}

	// Valid engine action kinds (including tcp_overlap) must be accepted.
	validOverlap := `{"schema_version":1,"version":2,"issued_at":"` + base + `","ttl_seconds":3600,"starter_strategies":[{"name":"cover-overlap","strategy":{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"tcp_overlap","params":{"preset":"tls_cover_568_vk","offset":1}}}]}}]}`
	if _, err := ParseAndValidate([]byte(validOverlap)); err != nil {
		t.Fatalf("valid tcp_overlap strategy rejected: %v", err)
	}
}

func TestParseAndValidateRejectsLocalPresets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-payloads.json")
	t.Cleanup(func() { _, _, _ = strategy.LoadFakePresetFile(filepath.Join(dir, "absent.json")) })
	if err := os.WriteFile(path, []byte(`{"payloads":[{"name":"user_test","hex":"0102"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, skipped, err := strategy.LoadFakePresetFile(path); err != nil || n != 1 {
		t.Fatalf("load local preset: n = %d, skipped = %v, err = %v", n, skipped, err)
	}
	for _, action := range []string{
		`{"kind":"tcp_overlap","params":{"preset":"user_test","offset":1}}`,
		`{"kind":"tamper","params":{"field":"payload","mode":"replace","preset":"user_test"},"left":{"kind":"send"}}`,
	} {
		wire := json.RawMessage(`{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":` + action + `}]}`)
		if _, err := strategy.Unmarshal(wire, strategy.DefaultLimits()); err != nil {
			t.Fatalf("standalone strategy should resolve a local preset: %v", err)
		}
		b, err := DefaultBootstrap()
		if err != nil {
			t.Fatal(err)
		}
		b.StarterStrategies = []StarterStrategy{{Name: "local", Strategy: wire}}
		if err := b.validate(); err == nil || !strings.Contains(err.Error(), "user_test") {
			t.Errorf("bundle validation should reject the local preset: %v", err)
		}
	}
}

func TestStoreLifecycleTTLOfflineLKGAndRollback(t *testing.T) {
	priv, pubHex := testKeyPair(3)
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	store := NewStore(dir, pubHex)
	store.now = func() time.Time { return now }

	// 1. Fresh store starts on embedded bootstrap.
	b, st, err := store.LoadActive()
	if err != nil {
		t.Fatalf("LoadActive embedded: %v", err)
	}
	if st.Source != SourceEmbedded || b.Version != 1 || st.CanRollback {
		t.Fatalf("unexpected initial state: v=%d st=%+v", b.Version, st)
	}

	// 2. Expired remote bundle is rejected.
	expiredRaw := makeTestBundleJSON(t, 2, now.Add(-2*time.Hour), 3600, "www.apple.com")
	expiredSig := ed25519.Sign(priv, Message(expiredRaw))
	if _, _, err := store.ApplySigned(expiredRaw, expiredSig); err == nil {
		t.Fatal("expired remote bundle was accepted")
	}

	// 3. Apply valid v2 bundle.
	v2Raw := makeTestBundleJSON(t, 2, now.Add(-time.Minute), 3600, "www.apple.com")
	v2Sig := ed25519.Sign(priv, Message(v2Raw))
	b2, changed, err := store.ApplySigned(v2Raw, v2Sig)
	if err != nil || !changed || b2.Version != 2 {
		t.Fatalf("ApplySigned v2: b=%v changed=%v err=%v", b2, changed, err)
	}

	// 4. Downgrade to v1 is rejected.
	v1Raw := makeTestBundleJSON(t, 1, now, 3600, "www.apple.com")
	v1Sig := ed25519.Sign(priv, Message(v1Raw))
	if _, _, err := store.ApplySigned(v1Raw, v1Sig); err == nil {
		t.Fatal("downgrade to v1 was accepted")
	}

	// 5. Apply valid v3 bundle (v2 saved as prev).
	v3Raw := makeTestBundleJSON(t, 3, now, 3600, "www.cloudflare.com")
	v3Sig := ed25519.Sign(priv, Message(v3Raw))
	b3, changed, err := store.ApplySigned(v3Raw, v3Sig)
	if err != nil || !changed || b3.Version != 3 {
		t.Fatalf("ApplySigned v3: b=%v changed=%v err=%v", b3, changed, err)
	}

	// 6. Offline LKG fallback after TTL expires: still loads v3 with Stale=true.
	offlineStore := NewStore(dir, pubHex)
	offlineStore.now = func() time.Time { return now.Add(48 * time.Hour) }
	loaded, st, err := offlineStore.LoadActive()
	if err != nil || loaded.Version != 3 || !st.Stale || st.Source != SourceCached {
		t.Fatalf("offline LKG load: v=%v st=%+v err=%v", loaded, st, err)
	}

	// 7. Rollback reverts v3 -> v2 and blocks re-applying v3.
	rb, st, err := store.Rollback()
	if err != nil || rb.Version != 2 || st.RejectedVersion != 3 {
		t.Fatalf("Rollback v3->v2: v=%v st=%+v err=%v", rb, st, err)
	}
	if _, _, err := store.ApplySigned(v3Raw, v3Sig); err == nil {
		t.Fatal("rolled-back v3 was re-applied")
	}

	// 8. Newer v4 succeeds after rollback of v3.
	v4Raw := makeTestBundleJSON(t, 4, now, 3600, "www.microsoft.com")
	v4Sig := ed25519.Sign(priv, Message(v4Raw))
	if b4, changed, err := store.ApplySigned(v4Raw, v4Sig); err != nil || !changed || b4.Version != 4 {
		t.Fatalf("ApplySigned v4 after rollback: b=%v changed=%v err=%v", b4, changed, err)
	}

	// 9. Corrupted active file on disk falls back to verified prev (v2).
	if err := os.WriteFile(filepath.Join(dir, activeBundleFile), []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded := NewStore(dir, pubHex)
	reloaded.now = func() time.Time { return now }
	bPrev, stPrev, err := reloaded.LoadActive()
	if err != nil || bPrev.Version != 2 || stPrev.Source != SourceCached {
		t.Fatalf("corrupted active fallback: v=%v st=%+v err=%v", bPrev, stPrev, err)
	}

	// 10. Rollback when no prev exists reverts cleanly to embedded bootstrap.
	_ = os.Remove(filepath.Join(dir, prevBundleFile))
	_ = os.Remove(filepath.Join(dir, prevSigFile))
	bEmb, stEmb, err := reloaded.Rollback()
	if err != nil || stEmb.Source != SourceEmbedded || bEmb.Version != 1 {
		t.Fatalf("rollback to embedded: v=%v st=%+v err=%v", bEmb, stEmb, err)
	}
}

func TestStoreRefreshPreservesBackupAfterInvalidActiveFallback(t *testing.T) {
	priv, pubHex := testKeyPair(6)
	dir := t.TempDir()
	now := time.Now().UTC()
	store := NewStore(dir, pubHex)
	for _, version := range []int{2, 3} {
		raw := makeTestBundleJSON(t, version, now, 3600, "www.apple.com")
		if _, _, err := store.ApplySigned(raw, ed25519.Sign(priv, Message(raw))); err != nil {
			t.Fatalf("ApplySigned v%d: %v", version, err)
		}
	}
	// A previously accepted signed v3 can fail the stricter starter-strategy validator.
	invalid := []byte(`{"schema_version":1,"version":3,"issued_at":"` + now.Format(time.RFC3339) + `","ttl_seconds":3600,"starter_strategies":[{"name":"bad","strategy":{"rules":[{"direction":"outbound","trigger":{"match":"always"},"action":{"kind":"duplicate"}}]}}]}`)
	if err := os.WriteFile(filepath.Join(dir, activeBundleFile), invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, activeSigFile), ed25519.Sign(priv, Message(invalid)), 0o600); err != nil {
		t.Fatal(err)
	}

	reloaded := NewStore(dir, pubHex)
	if _, st, err := reloaded.LoadActive(); err != nil || st.Version != 2 || st.ActivePath != filepath.Join(dir, prevBundleFile) {
		t.Fatalf("LoadActive: status = %+v, err = %v; want cached backup v2", st, err)
	}
	raw := makeTestBundleJSON(t, 4, now, 3600, "www.cloudflare.com")
	if _, changed, err := reloaded.ApplySigned(raw, ed25519.Sign(priv, Message(raw))); err != nil || !changed {
		t.Fatalf("ApplySigned v4: changed = %v, err = %v", changed, err)
	}
	if _, st, err := reloaded.Rollback(); err != nil || st.Version != 2 || st.RejectedVersion != 4 {
		t.Fatalf("Rollback: status = %+v, err = %v; want cached v2 with v4 rejected", st, err)
	}
}

func TestFetcherMultiMirrorAndFallbackClient(t *testing.T) {
	priv, pubHex := testKeyPair(5)
	raw := makeTestBundleJSON(t, 5, time.Now().UTC(), 3600, "www.apple.com")
	sig := ed25519.Sign(priv, Message(raw))

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	working := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/"+BundleFileName):
			_, _ = w.Write(raw)
		case strings.HasSuffix(r.URL.Path, "/"+SigFileName):
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer working.Close()

	// Primary mirror fails -> secondary mirror succeeds.
	f := NewFetcher([]string{failing.URL, working.URL})
	gotRaw, gotSig, mirror, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch mirror fallback failed: %v", err)
	}
	if mirror != working.URL {
		t.Fatalf("mirror = %q, want %q", mirror, working.URL)
	}
	if err := Verify(gotRaw, gotSig, pubHex); err != nil {
		t.Fatalf("Verify fetched bundle failed: %v", err)
	}

	// Direct client fails -> FallbackClient succeeds.
	fbUsed := false
	f2 := &Fetcher{
		Mirrors: []string{working.URL},
		Client: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			}),
		},
		FallbackClient: func() *http.Client {
			fbUsed = true
			return working.Client()
		},
		Timeout: 5 * time.Second,
	}
	gotRaw2, gotSig2, _, err := f2.Fetch(context.Background())
	if err != nil || !fbUsed {
		t.Fatalf("fallback client fetch: fbUsed=%v err=%v", fbUsed, err)
	}
	if err := Verify(gotRaw2, gotSig2, pubHex); err != nil {
		t.Fatalf("Verify fallback bundle failed: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }
