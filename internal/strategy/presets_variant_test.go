package strategy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/fitting-1c/evasion/internal/tlsparse"
)

func withVariation(t *testing.T) {
	t.Helper()
	SetFakeVariation(true)
	t.Cleanup(func() { SetFakeVariation(false) })
}

func familyHost(name string, b []byte) string {
	for _, h := range fakeFamilies[name] {
		if bytes.Contains(b, []byte{byte(len(h) >> 8), byte(len(h))}) && bytes.Contains(b, []byte(h)) {
			return h
		}
	}
	return ""
}

func TestFakeVariantOffKeepsCanonicalHostname(t *testing.T) {
	SetFakeVariation(false)
	for _, name := range FakePresetNames() {
		got, ok := FakePresetVariant(name)
		ch, err := tlsparse.ParseClientHello(got)
		host, _ := ch.SNI(got)
		if !ok || err != nil || string(host) != fakePresets[name].sni {
			t.Fatalf("%s: без разнообразия нагрузка должна совпадать с пресетом", name)
		}
	}
}

func TestFakeVariantKeepsSizeBoundAndFamily(t *testing.T) {
	withVariation(t)
	for _, name := range FakePresetNames() {
		maxSize, _ := FakePresetMaxSize(name)
		hosts := map[string]bool{}
		lengths := map[int]bool{}
		for i := 0; i < 200; i++ {
			b, ok := FakePresetVariant(name)
			if !ok {
				t.Fatalf("%s: вариант не собран", name)
			}
			if len(b) > maxSize {
				t.Fatalf("%s: длина %d превышает %d", name, len(b), maxSize)
			}
			if _, err := tlsparse.ParseClientHello(b); err != nil {
				t.Fatalf("%s: вариант не годится как ClientHello", name)
			}
			h := familyHost(name, b)
			if h == "" {
				t.Fatalf("%s: SNI варианта не из семейства пресета", name)
			}
			hosts[h] = true
			lengths[len(b)] = true
		}
		if len(hosts) < 2 {
			t.Fatalf("%s: имя не меняется между соединениями", name)
		}
		if len(lengths) < 2 {
			t.Fatalf("%s: длина не меняется между соединениями", name)
		}
	}
}

func TestCoverVariantRespectsTightBudget(t *testing.T) {
	withVariation(t)
	for _, name := range CoverPresetNames() {
		for _, size := range []int{MinOverlapPayload, 600, 680} {
			b, ok := FakePresetBounded(name, size, NewFakePresetChoice(), false)
			if !ok || len(b) > size {
				t.Fatalf("%s/%d: %d байт", name, size, len(b))
			}
		}
	}
}

func TestLoadFakePresetFile(t *testing.T) {
	withVariation(t)
	t.Cleanup(func() { fakeExtra.Store(nil) })
	dir := t.TempDir()
	if n, skipped, err := LoadFakePresetFile(filepath.Join(dir, "none.json")); n != 0 || skipped != nil || err != nil {
		t.Fatalf("нет файла: %d %v %v", n, skipped, err)
	}
	path := filepath.Join(dir, "fake-payloads.json")
	_ = os.WriteFile(path, []byte(`{"payloads":[
		{"name":"user_example","sni":"www.example.com"},
		{"name":"user_long_sni","sni":"`+string(bytes.Repeat([]byte("a"), 63))+`.example.com"},
		{"name":"user_raw","hex":"16030100020102"},
		{"name":"tls_clienthello_google","sni":"x.example"},
		{"name":"user_both","sni":"a.example","hex":"00"},
		{"name":"user_badhost","sni":"bad host"},
		{"name":"user_raw","hex":"00"},
		{"name":"user_long","hex":"`+string(bytes.Repeat([]byte("00"), 5000))+`"}
	]}`), 0o644)
	n, skipped, err := LoadFakePresetFile(path)
	if err != nil || n != 3 || len(skipped) != 5 {
		t.Fatalf("загружено %d, пропущено %v, err %v", n, skipped, err)
	}
	b, ok := FakePreset("user_example")
	if !ok || !bytes.Contains(b, []byte("www.example.com")) {
		t.Fatal("пресет из SNI не собран")
	}
	if raw, _ := FakePreset("user_raw"); !bytes.Equal(raw, []byte{0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x02}) {
		t.Fatal("hex-пресет искажён")
	}
	for _, name := range []string{"user_example", "user_long_sni", "user_raw"} {
		want, _ := FakePreset(name)
		tcp, ok := FakePresetBounded(name, MaxTCPFakePayload, NewFakePresetChoice(), true)
		if !ok || !bytes.Equal(tcp, want) {
			t.Fatalf("%s: loaded preset does not fit the TCP budget unchanged (size %d, budget %d)", name, len(want), MaxTCPFakePayload)
		}
		got, ok := FakePresetBounded(name, len(want), NewFakePresetChoice(), true)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s: loaded preset changed", name)
		}
		if _, ok := FakePresetBounded(name, len(want)-1, NewFakePresetChoice(), true); ok {
			t.Fatalf("%s: loaded preset exceeded the packet budget", name)
		}
	}
	if g, _ := FakePreset(PresetTLSGoogle); !bytes.Contains(g, []byte("www.google.com")) {
		t.Fatal("встроенный пресет подменён файлом")
	}
	p := &TamperParams{Field: FieldPayload, Mode: TamperReplace, Preset: "user_example"}
	if err := p.validate(DefaultLimits()); err != nil {
		t.Fatalf("стратегия с пресетом из файла отвергнута: %v", err)
	}
	found := false
	for _, name := range FakePresetNames() {
		found = found || name == "user_example"
	}
	if !found {
		t.Fatal("пресет из файла не виден генератору")
	}
	_ = os.WriteFile(path, []byte(`{broken`), 0o644)
	if _, _, err := LoadFakePresetFile(path); err == nil {
		t.Fatal("битый файл принят")
	}
	if _, ok := FakePreset("user_example"); !ok {
		t.Fatal("битый файл стёр прежние пресеты; встроенные и загруженные должны остаться")
	}
	_ = os.WriteFile(path, bytes.Repeat([]byte(" "), fakeFileMaxBytes+1), 0o644)
	if _, _, err := LoadFakePresetFile(path); err == nil {
		t.Fatal("слишком большой файл принят")
	}
}
