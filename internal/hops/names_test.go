package hops

import (
	"net/netip"
	"testing"
	"time"
)

func TestNamesLookup(t *testing.T) {
	n := NewNames(8, time.Minute)
	now := time.Unix(1000, 0)
	n.now = func() time.Time { return now }
	a := netip.MustParseAddr("142.250.74.14")

	if _, ok := n.Name(a); ok {
		t.Fatal("имя у неизвестного адреса")
	}
	n.Observe(netip.AddrFrom16(a.As16()), "www.youtube.com")
	if got, ok := n.Name(a); !ok || got != "www.youtube.com" {
		t.Fatalf("Name = %q, %v", got, ok)
	}
	now = now.Add(2 * time.Minute)
	if _, ok := n.Name(a); ok {
		t.Fatal("просроченная запись отдала имя")
	}
	n.Observe(a, "googlevideo.com")
	if got, _ := n.Name(a); got != "googlevideo.com" {
		t.Fatalf("после истечения имя не обновилось: %q", got)
	}
}

func TestNamesSharedAddressIsAmbiguous(t *testing.T) {
	n := NewNames(8, time.Minute)
	a := netip.MustParseAddr("104.16.1.1")
	n.Observe(a, "site-a.example")
	n.Observe(a, "site-b.example")
	if got, ok := n.Name(a); ok {
		t.Fatalf("адрес с двумя именами отдал %q", got)
	}
	n.Observe(a, "site-a.example")
	if _, ok := n.Name(a); ok {
		t.Fatal("повтор одного из имён снял признак общего адреса")
	}
}

func TestNamesBounded(t *testing.T) {
	n := NewNames(2, time.Minute)
	now := time.Unix(1000, 0)
	n.now = func() time.Time { return now }
	a, b, c := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	n.Observe(a, "a.example")
	n.Observe(b, "b.example")
	n.Observe(c, "c.example")
	if len(n.entries) != 2 {
		t.Fatalf("записей %d при ёмкости 2", len(n.entries))
	}
	if _, ok := n.Name(a); ok {
		t.Fatal("самая давняя запись не вытеснена")
	}
	now = now.Add(2 * time.Minute)
	n.Observe(a, "a.example")
	if len(n.entries) != 1 {
		t.Fatalf("просроченные записи не вычищены: %d", len(n.entries))
	}
}

func TestNamesNil(t *testing.T) {
	var n *Names
	n.Observe(netip.MustParseAddr("10.0.0.1"), "x")
	if _, ok := n.Name(netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatal("nil-кэш отдал имя")
	}
}
