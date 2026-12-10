package main

import (
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/discordvoice"
)

const (
	discordVoiceFlowTTL = 2 * time.Minute
	discordVoiceMaxFlow = 2048
)

type discordVoiceFlowKey struct {
	local  netip.AddrPort
	remote netip.AddrPort
}

type discordVoiceFlowEntry struct {
	last time.Time
	kind string
}

// discordVoiceFlowClassifier admits UDP flows to Discord voice capture/tunneling
// only after classifying the flow by protocol signature (IP Discovery, STUN
// Binding, or WebRTC DTLS ClientHello), preventing blind port-only capture across
// the full 50000-65535 range.
type discordVoiceFlowClassifier struct {
	mu    sync.Mutex
	flows map[discordVoiceFlowKey]discordVoiceFlowEntry
	now   func() time.Time
}

func newDiscordVoiceFlowClassifier() *discordVoiceFlowClassifier {
	return &discordVoiceFlowClassifier{
		flows: make(map[discordVoiceFlowKey]discordVoiceFlowEntry),
		now:   time.Now,
	}
}

func isDiscordDTLSClientHello(payload []byte) bool {
	if len(payload) < 25 {
		return false
	}
	// DTLS record header: ContentType=Handshake(22), Version=DTLS 1.0(0xfeff) or 1.2(0xfefd),
	// HandshakeType at byte 13 = ClientHello(1).
	return payload[0] == 0x16 && payload[1] == 0xfe && (payload[2] == 0xfd || payload[2] == 0xff) && payload[13] == 0x01
}

func classifyDiscordVoicePayload(dstPort uint16, payload []byte) string {
	if discordvoice.IsIPDiscoveryRequest(payload) {
		return "ip_discovery"
	}
	if !isVoiceMediaPort(dstPort) {
		return ""
	}
	if discordvoice.IsSTUNBindingRequest(payload) {
		return "stun"
	}
	if isDiscordDTLSClientHello(payload) {
		return "dtls"
	}
	return ""
}

// Allow returns true if the packet belongs to an already-classified Discord voice
// flow or starts a new one with a recognized voice protocol handshake.
func (c *discordVoiceFlowClassifier) Allow(local, remote netip.AddrPort, payload []byte) bool {
	if !local.IsValid() || !remote.IsValid() {
		return false
	}
	key := discordVoiceFlowKey{
		local:  netip.AddrPortFrom(local.Addr().Unmap(), local.Port()),
		remote: netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()),
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if entry, ok := c.flows[key]; ok {
		if now.Sub(entry.last) <= discordVoiceFlowTTL {
			entry.last = now
			c.flows[key] = entry
			return true
		}
		delete(c.flows, key)
	}

	kind := classifyDiscordVoicePayload(key.remote.Port(), payload)
	if kind == "" {
		return false
	}
	if len(c.flows) >= discordVoiceMaxFlow {
		for k, v := range c.flows {
			if now.Sub(v.last) > discordVoiceFlowTTL {
				delete(c.flows, k)
			}
		}
		if len(c.flows) >= discordVoiceMaxFlow {
			return false
		}
	}
	c.flows[key] = discordVoiceFlowEntry{last: now, kind: kind}
	return true
}
