package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestConnDiagClassifiesOutcomes(t *testing.T) {
	d := newConnDiag(t.TempDir(), nil)
	now := time.Now()
	d.now = func() time.Time { return now }
	d.hello(1, "www.youtube.com")
	d.hello(2, "rr1---sn-x.googlevideo.com")
	d.hello(3, "gateway.discord.gg")
	d.hello(4, "gateway.discord.gg")
	d.retransmit(2, "rr1---sn-x.googlevideo.com", "s1")
	d.hello(2, "rr1---sn-x.googlevideo.com") // ClientHello повторён тем же соединением — один срыв
	ip := netip.MustParseAddr("162.159.135.232")
	d.synAck(ip, 57)
	d.reset("gateway.discord.gg", "s2", ip, 249)
	d.reset("gateway.discord.gg", "s2", ip, 57)
	d.stall("www.youtube.com")
	now = now.Add(connDiagSettle + time.Second)
	got := d.summary()
	for _, want := range []string{
		"YouTube: подключений 1, удачно 1, без ответа 0, зависло 1",
		"YouTube видео: подключений 1, удачно 0, без ответа 1",
		"Discord: подключений 2, удачно 0, без ответа 0, сброс 2 (провайдером 1)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary %q lacks %q", got, want)
		}
	}
	if d.recent[1].Kind != "сброс провайдером" || d.recent[2].Kind != "сброс" {
		t.Fatalf("recent = %+v", d.recent)
	}
	d.write()
}

func TestConnServiceGroups(t *testing.T) {
	for sni, want := range map[string]string{"i.ytimg.com": "YouTube", "cdn.discordapp.com": "Discord", "scontent.xx.fbcdn.net": "Instagram", "example.org": "другие", "evilyoutube.com": "другие"} {
		if got := connService(sni); got != want {
			t.Errorf("%s: %s, want %s", sni, got, want)
		}
	}
	for sni, want := range map[string]string{"threads.com": "Threads", "i.threads.net": "Threads", "notthreads.com": "другие"} {
		if got := connService(sni); got != want {
			t.Errorf("%s: %s, want %s", sni, got, want)
		}
	}
}
