package tlsparse

import (
	"encoding/binary"
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
)

func TestCutPointsExtensionBoundaries(t *testing.T) {
	data := realClientHello(t, "www.example.com")
	ch, err := ParseClientHello(data)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[core.CutKind]int{}
	prev := -1
	for _, p := range ch.CutPoints(nil) {
		if p.Offset < prev {
			t.Fatalf("точки не упорядочены: %s на %d после %d", p.Kind, p.Offset, prev)
		}
		prev = p.Offset
		seen[p.Kind] = p.Offset
	}
	extLen, ok := seen[core.CutExtLen]
	if !ok {
		t.Fatal("нет точки ext_len")
	}
	if got := int(binary.BigEndian.Uint16(data[extLen:])); got != ch.ExtensionsLen {
		t.Fatalf("по ext_len лежит длина %d, ожидалась %d", got, ch.ExtensionsLen)
	}
	sniExt, ok := seen[core.CutSNIExt]
	if !ok {
		t.Fatal("нет точки sni_ext")
	}
	if typ := binary.BigEndian.Uint16(data[sniExt:]); typ != extServerName {
		t.Fatalf("по sni_ext лежит расширение 0x%04x, ожидалось server_name", typ)
	}
	if sniExt >= seen[core.CutBeforeSNI] || sniExt < seen[core.CutExtensions] {
		t.Fatalf("sni_ext %d вне [extensions %d, before_sni %d)", sniExt, seen[core.CutExtensions], seen[core.CutBeforeSNI])
	}
}

func TestCutPointsNoSNIExtWithoutName(t *testing.T) {
	ch, err := ParseClientHello(realClientHello(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ch.CutPoints(nil) {
		if p.Kind == core.CutSNIExt {
			t.Fatal("точка sni_ext без расширения server_name")
		}
	}
}
