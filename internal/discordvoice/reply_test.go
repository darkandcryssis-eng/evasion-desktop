package discordvoice

import (
	"net/netip"
	"testing"

	"github.com/fitting-1c/evasion/internal/packet"
)

func TestDiscoveryReplyRoundTrip(t *testing.T) {
	request := make([]byte, 74)
	request[1], request[3] = 1, 70
	copy(request[4:8], []byte{0xde, 0xad, 0xbe, 0xef})
	addr := netip.MustParseAddr("203.0.113.77")
	reply, ok := DiscoveryReply(request, addr, 51234)
	if !ok || !IsIPDiscovery(reply) || IsIPDiscoveryRequest(reply) {
		t.Fatalf("reply not recognised: %x", reply)
	}
	if string(reply[4:8]) != string(request[4:8]) {
		t.Fatal("ssrc not echoed")
	}
	got, port, ok := ParseDiscoveryReply(reply)
	if !ok || got != addr || port != 51234 {
		t.Fatalf("parsed %v:%d ok=%v", got, port, ok)
	}
	if _, _, ok := ParseDiscoveryReply(request); ok {
		t.Fatal("request parsed as reply")
	}
	if _, ok := DiscoveryReply(reply, addr, 1); ok {
		t.Fatal("reply built for a non-request")
	}
}

func TestBuildLocalReplySwapsEndpoints(t *testing.T) {
	raw := buildUDPv4(t, make([]byte, 74))
	d, _ := packet.Dissect(raw)
	u, _ := d.UDP(raw)
	payload := []byte("local reply payload")
	out, err := BuildLocalReply(raw, payload)
	if err != nil {
		t.Fatal(err)
	}
	nd, err := packet.Dissect(out)
	if err != nil {
		t.Fatal(err)
	}
	nu, _ := nd.UDP(out)
	if nu.SrcPort() != u.DstPort() || nu.DstPort() != u.SrcPort() {
		t.Fatalf("ports %d->%d", nu.SrcPort(), nu.DstPort())
	}
	if string(out[12:16]) != string(raw[16:20]) || string(out[16:20]) != string(raw[12:16]) {
		t.Fatal("addresses not swapped")
	}
	got, _ := nd.Payload(out)
	if string(got) != string(payload) {
		t.Fatalf("payload %q", got)
	}
	check := append([]byte(nil), out...)
	if !nd.RecomputeChecksums(check) || string(check) != string(out) {
		t.Fatal("checksums are not final")
	}
}
