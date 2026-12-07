package tlsfake

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/fitting-1c/evasion/internal/tlsparse"
)

func randFill(b []byte) { _, _ = rand.Read(b) }

// extTypes перечисляет типы расширений ClientHello по порядку.
func extTypes(t *testing.T, buf []byte) []uint16 {
	t.Helper()
	p := 9 + 2 + 32
	p += 1 + int(buf[p])
	p += 2 + int(binary.BigEndian.Uint16(buf[p:]))
	p += 1 + int(buf[p])
	end := p + 2 + int(binary.BigEndian.Uint16(buf[p:]))
	var out []uint16
	for q := p + 2; q < end; {
		out = append(out, binary.BigEndian.Uint16(buf[q:]))
		q += 4 + int(binary.BigEndian.Uint16(buf[q+2:]))
	}
	return out
}

func sniOf(t *testing.T, buf []byte) string {
	t.Helper()
	ch, err := tlsparse.ParseClientHello(buf)
	if err != nil {
		t.Fatalf("клон не разобрался: %v", err)
	}
	name, ok := ch.SNI(buf)
	if !ok {
		t.Fatal("в клоне нет SNI")
	}
	return string(name)
}

func TestCloneKeepsShapeAndSize(t *testing.T) {
	psk := tlsExtension(extPreSharedKey, bytes.Repeat([]byte{0x77}, 60))
	pad := tlsExtension(extPadding, make([]byte, 120))
	orig := buildClientHelloExt("rutracker.org", append(pad, psk...))

	got, ok := CloneClientHello(orig, "www.google.com", randFill)
	if !ok {
		t.Fatal("клон не собран")
	}
	if len(got) != len(orig) {
		t.Fatalf("длина клона %d, оригинала %d", len(got), len(orig))
	}
	if s := sniOf(t, got); s != "www.google.com" {
		t.Fatalf("SNI клона %q", s)
	}
	want := extTypes(t, orig)
	want = want[:len(want)-1] // pre_shared_key удалён
	if g := extTypes(t, got); !equalU16(g, want) {
		t.Fatalf("расширения клона %v, ожидались %v", g, want)
	}
	if bytes.Equal(got[11:43], orig[11:43]) {
		t.Fatal("random клона совпадает с оригиналом")
	}
	if bytes.Contains(got, []byte("rutracker")) {
		t.Fatal("клон содержит настоящее имя")
	}
}

func TestCloneWithoutPaddingAddsIt(t *testing.T) {
	orig := buildClientHello("a-very-long-blocked-name.example.org")
	got, ok := CloneClientHello(orig, "ya.ru", nil)
	if !ok {
		t.Fatal("клон не собран")
	}
	if len(got) != len(orig) {
		t.Fatalf("длина клона %d, оригинала %d", len(got), len(orig))
	}
	if s := sniOf(t, got); s != "ya.ru" {
		t.Fatalf("SNI клона %q", s)
	}
	if types := extTypes(t, got); types[len(types)-1] != extPadding {
		t.Fatalf("padding не добавлен: %v", types)
	}
}

func TestCloneLongerNameGrows(t *testing.T) {
	orig := buildClientHello("vk.ru")
	got, ok := CloneClientHello(orig, "www.microsoft.com", nil)
	if !ok {
		t.Fatal("клон не собран")
	}
	if len(got) != len(orig)+len("www.microsoft.com")-len("vk.ru") {
		t.Fatalf("длина клона %d при оригинале %d", len(got), len(orig))
	}
	sniOf(t, got)
}

func TestCloneDropsPostQuantumKeyWhenTooLong(t *testing.T) {
	// Гибридный ключ X25519MLKEM768 — 1216 байт: ClientHello длиннее MTU.
	shares := append(u16(0x11ec), u16(1216)...)
	shares = append(shares, make([]byte, 1216)...)
	shares = append(shares, u16(0x001d)...)
	shares = append(shares, u16(32)...)
	shares = append(shares, make([]byte, 32)...)
	ks := tlsExtension(extKeyShare, append(u16(len(shares)), shares...))
	orig := buildClientHelloExt("discord.com", ks)
	if len(orig) <= MaxCloneSize {
		t.Fatalf("тестовый ClientHello %d байт должен быть длиннее предела", len(orig))
	}
	got, ok := CloneClientHello(orig, "www.google.com", randFill)
	if !ok {
		t.Fatal("клон не собран")
	}
	if len(got) != MaxCloneSize {
		t.Fatalf("длина клона %d, ожидалось %d", len(got), MaxCloneSize)
	}
	if s := sniOf(t, got); s != "www.google.com" {
		t.Fatalf("SNI клона %q", s)
	}
}

func TestCloneRejects(t *testing.T) {
	good := buildClientHello("discord.com")
	noSNI := buildClientHello("")
	truncated := good[:len(good)-3]
	badExt := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(badExt[len(badExt)-2:], 0xffff)
	for name, tc := range map[string]struct {
		in  []byte
		sni string
	}{
		"empty":       {nil, "ya.ru"},
		"no sni":      {noSNI, "ya.ru"},
		"truncated":   {truncated, "ya.ru"},
		"bad ext len": {badExt, "ya.ru"},
		"not tls":     {[]byte("GET / HTTP/1.1\r\n\r\n"), "ya.ru"},
		"bad name":    {good, "a.com\n!b.com"},
		"upper name":  {good, "Google.com"},
	} {
		if _, ok := CloneClientHello(tc.in, tc.sni, nil); ok {
			t.Errorf("%s: клон собран, ожидался отказ", name)
		}
	}
}

func TestValidHostName(t *testing.T) {
	for name, want := range map[string]bool{
		"www.google.com": true, "ya.ru": true, "xn--d1acufc.xn--p1ai": true, "a": true,
		"": false, ".a.com": false, "a.com.": false, "a..com": false, "-a.com": false,
		"a-.com": false, "a_b.com": false, "a.com\n": false, "a com": false,
	} {
		if got := ValidHostName(name); got != want {
			t.Errorf("ValidHostName(%q) = %v, want %v", name, got, want)
		}
	}
}

func FuzzCloneClientHello(f *testing.F) {
	f.Add(buildClientHello("discord.com"))
	f.Add(buildClientHelloExt("x.org", tlsExtension(extPadding, make([]byte, 40))))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, in []byte) {
		out, ok := CloneClientHello(in, "www.google.com", nil)
		if !ok {
			return
		}
		if len(out) > max(len(in), MaxCloneSize)+len("www.google.com") {
			t.Fatalf("клон %d байт из %d", len(out), len(in))
		}
		if _, err := tlsparse.ParseClientHello(out); err != nil {
			t.Fatalf("клон не разбирается: %v", err)
		}
	})
}

func equalU16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
