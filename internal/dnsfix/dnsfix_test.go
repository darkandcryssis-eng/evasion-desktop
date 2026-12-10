package dnsfix

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"golang.org/x/net/dns/dnsmessage"
)

func udpQueryPacket(t *testing.T, ipv6 bool, name string, qtype uint16) []byte {
	t.Helper()
	msg, err := BuildQuery(0x1234, name, qtype)
	if err != nil {
		t.Fatal(err)
	}
	udp := make([]byte, 8+len(msg))
	binary.BigEndian.PutUint16(udp[0:], 50123)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], msg)
	if ipv6 {
		pkt := make([]byte, 40+len(udp))
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:], uint16(len(udp)))
		pkt[6], pkt[7] = 17, 64
		copy(pkt[8:24], netip.MustParseAddr("fd00::2").AsSlice())
		copy(pkt[24:40], netip.MustParseAddr("fd00::53").AsSlice())
		copy(pkt[40:], udp)
		return pkt
	}
	pkt := make([]byte, 20+len(udp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8], pkt[9] = 64, 17
	copy(pkt[12:16], []byte{192, 168, 1, 10})
	copy(pkt[16:20], []byte{192, 168, 1, 1})
	copy(pkt[20:], udp)
	return pkt
}

func dohAnswer(t *testing.T, query []byte, addrs []netip.Addr) []byte {
	t.Helper()
	q, err := ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return BuildResponse(query, q, addrs, 300)
}

func TestQueryRoundTrip(t *testing.T) {
	msg, err := BuildQuery(7, "WWW.YouTube.com.", TypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseQuery(msg)
	if err != nil {
		t.Fatal(err)
	}
	if q.ID != 7 || q.Name != "www.youtube.com" || q.Type != TypeAAAA || q.Class != classIN || !q.RD {
		t.Fatalf("вопрос: %+v", q)
	}
	addrs := []netip.Addr{netip.MustParseAddr("142.250.74.14"), netip.MustParseAddr("2a00:1450:4010:c05::5b")}
	resp := BuildResponse(msg, q, addrs, 60)
	got, ttl, err := ParseAnswers(resp)
	if err != nil || ttl != 60 || len(got) != 1 || got[0] != addrs[1] {
		t.Fatalf("AAAA-ответ: %v ttl=%d err=%v", got, ttl, err)
	}
	if binary.BigEndian.Uint16(resp[0:]) != 7 || resp[2]&0x80 == 0 {
		t.Fatal("в ответе потерян ID или флаг ответа")
	}
}

func TestParseQueryRejectsResponsesAndJunk(t *testing.T) {
	msg, _ := BuildQuery(1, "youtube.com", TypeA)
	q, _ := ParseQuery(msg)
	if _, err := ParseQuery(BuildResponse(msg, q, nil, 1)); err == nil {
		t.Fatal("ответ принят за запрос")
	}
	for _, junk := range [][]byte{nil, make([]byte, 11), append(append([]byte{}, msg[:12]...), 70)} {
		if _, err := ParseQuery(junk); err == nil {
			t.Fatalf("принят мусор %v", junk)
		}
	}
}

func TestParseAnswersSkipsCNAME(t *testing.T) {
	// Ответ: CNAME (сжатое имя) и затем A.
	query, _ := BuildQuery(9, "rr1.googlevideo.com", TypeA)
	q, _ := ParseQuery(query)
	resp := BuildResponse(query, q, nil, 0)
	binary.BigEndian.PutUint16(resp[6:], 2)
	resp = append(resp, 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xC0, 0x0C) // CNAME → само имя
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 90, 0, 4, 74, 125, 1, 2)
	got, ttl, err := ParseAnswers(resp)
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("74.125.1.2") || ttl != 90 {
		t.Fatalf("адреса: %v ttl=%d err=%v", got, ttl, err)
	}
}

func TestReplyPacketSwapsAndChecksums(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		pkt := udpQueryPacket(t, v6, "www.youtube.com", TypeA)
		q, err := ParsePacket(pkt)
		if err != nil {
			t.Fatal(err)
		}
		answer := BuildResponse(q.Payload, q.Question, []netip.Addr{netip.MustParseAddr("142.250.74.14")}, 60)
		out := q.Reply(answer)
		ipLen := 20
		var pseudo uint32
		if v6 {
			ipLen = 40
			if netip.AddrFrom16([16]byte(out[8:24])) != netip.MustParseAddr("fd00::53") || netip.AddrFrom16([16]byte(out[24:40])) != netip.MustParseAddr("fd00::2") {
				t.Fatal("IPv6: адреса не поменялись местами")
			}
			pseudo = pseudoIPv6(out[8:24], out[24:40], len(out)-40)
		} else {
			if checksum(out[:20], 0) != 0 {
				t.Fatal("IPv4: неверная сумма заголовка")
			}
			if [4]byte(out[12:16]) != [4]byte{192, 168, 1, 1} || [4]byte(out[16:20]) != [4]byte{192, 168, 1, 10} {
				t.Fatal("IPv4: адреса не поменялись местами")
			}
			pseudo = pseudoIPv4(out[12:16], out[16:20], len(out)-20)
		}
		udp := out[ipLen:]
		if binary.BigEndian.Uint16(udp[0:]) != 53 || binary.BigEndian.Uint16(udp[2:]) != 50123 {
			t.Fatal("порты не поменялись местами")
		}
		if checksum(udp, pseudo) != 0 {
			t.Fatalf("v6=%v: неверная сумма UDP", v6)
		}
		got, _, err := ParseAnswers(udp[8:])
		if err != nil || len(got) != 1 {
			t.Fatalf("ответ в пакете: %v %v", got, err)
		}
	}
}

func TestMatcher(t *testing.T) {
	for name, want := range map[string]bool{"youtube.com": true, "www.youtube.com": true, "rr13---sn-gvnuxaxjvh-bvwz.googlevideo.com": true, "i.ytimg.com": true,
		"notyoutube.com": false, "youtube.com.evil.ru": false, "googleapis.com": false, "ya.ru": false} {
		if YouTube.Match(name) != want {
			t.Errorf("%s: ждали %v", name, want)
		}
	}
}

func newDoH(t *testing.T, addrs map[string][]netip.Addr, calls *int) *Resolver {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := ParseQuery(body)
		if err != nil || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		mu.Lock()
		*calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dohAnswer(t, body, addrs[q.Name]))
	}))
	t.Cleanup(srv.Close)
	return &Resolver{Endpoints: []string{"http://127.0.0.1:1/dns-query", srv.URL + "/dns-query"}, Client: &http.Client{Timeout: 2 * time.Second}}
}

func TestResolverFallsBackAndCaches(t *testing.T) {
	calls := 0
	want := []netip.Addr{netip.MustParseAddr("142.250.74.14"), netip.MustParseAddr("2a00:1450::5b")}
	r := newDoH(t, map[string][]netip.Addr{"www.youtube.com": want}, &calls)
	got, err := r.Resolve(context.Background(), "www.youtube.com")
	if err != nil || len(got) != 2 {
		t.Fatalf("адреса: %v err=%v", got, err)
	}
	if r.best != 1 {
		t.Fatal("рабочий резолвер не запомнен первым")
	}
	before := calls
	if _, err := r.Resolve(context.Background(), "www.youtube.com"); err != nil || calls != before {
		t.Fatalf("повтор не взят из кэша: вызовов %d → %d", before, calls)
	}
}

type sent struct {
	mu   sync.Mutex
	pkts []capture.Packet
	ch   chan struct{}
}

func (s *sent) send(p capture.Packet) error {
	s.mu.Lock()
	s.pkts = append(s.pkts, capture.Packet{Data: append([]byte(nil), p.Data...), Reinject: p.Reinject})
	s.mu.Unlock()
	s.ch <- struct{}{}
	return nil
}

func TestFixerAnswersBlockedNamesAndPassesOthers(t *testing.T) {
	calls := 0
	addr := netip.MustParseAddr("142.250.74.14")
	out := &sent{ch: make(chan struct{}, 8)}
	f := &Fixer{Match: YouTube, Resolver: newDoH(t, map[string][]netip.Addr{"www.youtube.com": {addr}}, &calls), Send: out.send,
		Inbound: func(r any) (any, bool) { return "inbound", true }}

	if f.Handle(context.Background(), capture.Packet{Data: udpQueryPacket(t, false, "ya.ru", TypeA), Reinject: "out"}) {
		t.Fatal("чужой домен забран")
	}
	if !f.Handle(context.Background(), capture.Packet{Data: udpQueryPacket(t, false, "www.youtube.com", TypeA), Reinject: "out"}) {
		t.Fatal("запрос YouTube не забран")
	}
	select {
	case <-out.ch:
	case <-time.After(3 * time.Second):
		t.Fatal("ответ не отправлен")
	}
	p := out.pkts[0]
	if p.Reinject != "inbound" {
		t.Fatal("ответ ушёл не входящим пакетом")
	}
	got, _, err := ParseAnswers(p.Data[28:])
	if err != nil || len(got) != 1 || got[0] != addr {
		t.Fatalf("подменённый ответ: %v %v", got, err)
	}
	if a, _, _ := f.Stats(); a != 1 {
		t.Fatalf("подменено %d", a)
	}
}

func TestFixerPreservesServiceBindings(t *testing.T) {
	out := &sent{ch: make(chan struct{}, 2)}
	ech := []byte{0, 1, 0, 0, 5, 0, 3, 1, 2, 3}
	f := &Fixer{Match: YouTube, Send: out.send, Inbound: func(any) (any, bool) { return "inbound", true }}
	respond := func(ctx context.Context, wire []byte) ([]byte, error) {
		var q dnsmessage.Message
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		q.Response = true
		typ := q.Questions[0].Type
		q.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: typ, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.UnknownResource{Type: typ, Data: ech},
		}}
		return q.Pack()
	}
	f.Resolver = &Resolver{Exchange: respond}
	for i, typ := range []uint16{TypeHTTPS, TypeSVCB} {
		pkt := udpQueryPacket(t, false, "www.youtube.com", typ)
		want, err := respond(t.Context(), pkt[28:])
		if err != nil {
			t.Fatal(err)
		}
		if !f.Handle(t.Context(), capture.Packet{Data: pkt, Reinject: "out"}) {
			t.Fatalf("type %d not handled", typ)
		}
		select {
		case <-out.ch:
		case <-time.After(3 * time.Second):
			t.Fatal("no reply")
		}
		if got := out.pkts[i].Data[28:]; !bytes.Equal(got, want) {
			t.Fatalf("type %d binding not preserved: got %x want %x", typ, got, want)
		}
	}
	if f.Handle(t.Context(), capture.Packet{Data: udpQueryPacket(t, false, "www.youtube.com", 16), Reinject: "out"}) {
		t.Fatal("unrelated query type intercepted")
	}
	if f.Handle(t.Context(), capture.Packet{Data: udpQueryPacket(t, false, "example.com", TypeHTTPS), Reinject: "out"}) {
		t.Fatal("unrelated domain intercepted")
	}
}

func TestFixerPassesQueryWhenDoHFails(t *testing.T) {
	out := &sent{ch: make(chan struct{}, 2)}
	r := &Resolver{Endpoints: []string{"http://127.0.0.1:1/dns-query"}, Client: &http.Client{Timeout: time.Second}}
	f := &Fixer{Match: YouTube, Resolver: r, Send: out.send, Inbound: func(any) (any, bool) { return "inbound", true }}
	pkt := udpQueryPacket(t, true, "www.youtube.com", TypeAAAA)
	if !f.Handle(context.Background(), capture.Packet{Data: pkt, Reinject: "out"}) {
		t.Fatal("запрос не забран")
	}
	select {
	case <-out.ch:
	case <-time.After(3 * time.Second):
		t.Fatal("исходный запрос не пропущен после отказа DoH")
	}
	if out.pkts[0].Reinject != "out" || string(out.pkts[0].Data) != string(pkt) {
		t.Fatal("после отказа DoH ушёл не исходный запрос")
	}
}

func TestFixerSkipsBackendsWithoutInbound(t *testing.T) {
	f := &Fixer{Match: YouTube, Resolver: &Resolver{}, Send: func(capture.Packet) error { return nil }, Inbound: func(any) (any, bool) { return nil, false }}
	if f.Handle(context.Background(), capture.Packet{Data: udpQueryPacket(t, false, "www.youtube.com", TypeA)}) {
		t.Fatal("подмена без входящего адреса")
	}
}
