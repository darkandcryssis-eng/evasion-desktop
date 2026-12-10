package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func makeDiscordIPDiscoveryReq(ssrc uint32) []byte {
	b := make([]byte, 74)
	binary.BigEndian.PutUint16(b[0:2], 0x0001)
	binary.BigEndian.PutUint16(b[2:4], 70)
	binary.BigEndian.PutUint32(b[4:8], ssrc)
	return b
}

func makeSTUNBindingReq() []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], 0x0001)
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint32(b[4:8], 0x2112A442)
	return b
}

func makeDTLSClientHello() []byte {
	b := make([]byte, 40)
	b[0] = 0x16
	b[1] = 0xfe
	b[2] = 0xfd
	b[13] = 0x01
	return b
}

func TestVoiceMediaPortFullRange(t *testing.T) {
	for _, port := range []uint16{19294, 19301, 19303, 19344, 50000, 50100, 50101, 58123, 65535} {
		if !isVoiceMediaPort(port) {
			t.Errorf("isVoiceMediaPort(%d) = false, want true", port)
		}
	}
	for _, port := range []uint16{0, 53, 443, 3478, 19293, 19302, 19345, 27015, 49999} {
		if isVoiceMediaPort(port) {
			t.Errorf("isVoiceMediaPort(%d) = true, want false", port)
		}
	}
}

func TestDiscordVoiceFlowClassifierRejectsBlindPortCapture(t *testing.T) {
	now := time.Unix(1700000000, 0)
	c := newDiscordVoiceFlowClassifier()
	c.now = func() time.Time { return now }

	local := netip.MustParseAddrPort("192.168.1.10:52000")
	remoteHigh := netip.MustParseAddrPort("66.22.240.10:58432")
	remoteTop := netip.MustParseAddrPort("66.22.240.10:65535")
	remoteOther := netip.MustParseAddrPort("66.22.240.10:58433")
	rtpPayload := []byte{0x80, 0x78, 0x00, 0x01, 0x00, 0x00, 0x03, 0xc0, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb}
	randomPayload := []byte("not-discord-voice-game-or-p2p-udp")

	// Unclassified UDP on 50000-65535 must NOT be captured blindly.
	if c.Allow(local, remoteHigh, randomPayload) {
		t.Fatal("random UDP payload on high port was admitted without protocol classification")
	}
	if c.Allow(local, remoteHigh, rtpPayload) {
		t.Fatal("unclassified RTP payload was admitted before voice handshake")
	}

	// IP Discovery classifies the flow; follow-up RTP on the same 4-tuple is admitted.
	if !c.Allow(local, remoteHigh, makeDiscordIPDiscoveryReq(0x12345678)) {
		t.Fatal("IP Discovery request on port 58432 was rejected")
	}
	if !c.Allow(local, remoteHigh, rtpPayload) {
		t.Fatal("follow-up RTP packet on classified flow was rejected")
	}
	// A different 4-tuple on the same IP must still require classification.
	if c.Allow(local, remoteOther, rtpPayload) {
		t.Fatal("unclassified sibling flow was admitted")
	}

	// STUN Binding Request on port 65535 classifies the flow.
	if !c.Allow(local, remoteTop, makeSTUNBindingReq()) {
		t.Fatal("STUN Binding request on port 65535 was rejected")
	}
	if !c.Allow(local, remoteTop, rtpPayload) {
		t.Fatal("follow-up RTP on STUN-classified flow was rejected")
	}

	// STUN on Google STUN port 19302 must be rejected.
	if c.Allow(local, netip.MustParseAddrPort("142.250.21.127:19302"), makeSTUNBindingReq()) {
		t.Fatal("STUN on excluded port 19302 was admitted")
	}

	// WebRTC DTLS ClientHello on 50000-65535 classifies the flow.
	remoteDTLS := netip.MustParseAddrPort("66.22.240.11:61234")
	if !c.Allow(local, remoteDTLS, makeDTLSClientHello()) {
		t.Fatal("DTLS ClientHello on port 61234 was rejected")
	}
	if !c.Allow(local, remoteDTLS, rtpPayload) {
		t.Fatal("follow-up media on DTLS-classified flow was rejected")
	}

	// Idle flow expires after TTL and requires re-classification.
	now = now.Add(discordVoiceFlowTTL + time.Second)
	if c.Allow(local, remoteHigh, rtpPayload) {
		t.Fatal("expired flow was still admitted without new handshake")
	}
}
