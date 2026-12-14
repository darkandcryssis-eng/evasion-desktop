package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

type blockedDiscordTraceCapture struct{ closed chan struct{} }

func (c blockedDiscordTraceCapture) Recv() (capture.Packet, error) {
	<-c.closed
	return capture.Packet{}, io.EOF
}

func (c blockedDiscordTraceCapture) Close() error {
	close(c.closed)
	return nil
}

func TestDiscordPacketTraceCaptureRequiresOptIn(t *testing.T) {
	for _, tt := range []struct {
		name, value string
		wantOpen    bool
	}{
		{name: "default"},
		{name: "disabled", value: "0"},
		{name: "enabled", value: "1", wantOpen: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("EVASION_DISCORD_PACKET_TRACE", tt.value)
			trace := newDiscordPacketTrace(slog.New(slog.DiscardHandler), false, 0)
			opened := false
			stop := trace.start(t.Context(), func() (discordTraceCapture, error) {
				opened = true
				return nil, syscall.Errno(windivert.ErrFWPInUse)
			})
			if opened != tt.wantOpen || stop != nil {
				t.Fatalf("opened = %t, want %t; failed open must not register a stop function", opened, tt.wantOpen)
			}
		})
	}
}

func TestDiscordPacketTraceActivatesOnlyAfterCaptureOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		trace := &discordPacketTrace{logger: slog.New(slog.NewTextHandler(&logs, nil))}
		key := discordPacketKey{netip.MustParseAddrPort("192.168.1.7:50403"), netip.MustParseAddrPort("162.159.1.2:443")}
		trace.track(key, "discord.com", time.Now())
		stop := trace.start(t.Context(), func() (discordTraceCapture, error) {
			return nil, syscall.Errno(windivert.ErrFWPInUse)
		})
		if stop != nil {
			t.Fatal("failed open registered a stop function")
		}
		trace.track(key, "discord.com", time.Now())
		if trace.count != 0 || !strings.Contains(logs.String(), "наблюдение пакетов недоступно") {
			t.Fatalf("failed observer sampled traffic or did not warn: count=%d log=%s", trace.count, logs.String())
		}

		stream := blockedDiscordTraceCapture{closed: make(chan struct{})}
		stop = trace.start(t.Context(), func() (discordTraceCapture, error) { return stream, nil })
		if stop == nil {
			t.Fatal("successful open did not register a stop function")
		}
		trace.track(key, "discord.com", time.Now())
		synctest.Wait()
		stop()
		stop()
		if count := strings.Count(logs.String(), discordPacketTraceMessage); count != 1 {
			t.Fatalf("expected one sample from active observer, got %d: %s", count, logs.String())
		}
	})
}

func traceTestPacket(key discordPacketKey, inbound bool, iface uint32, flags byte, payload []byte) capture.Packet {
	from, to, dir := key.local, key.remote, core.DirectionOutbound
	if inbound {
		from, to, dir = to, from, core.DirectionInbound
	}
	b := make([]byte, 40+len(payload))
	b[0], b[8], b[9] = 0x45, 51, 6
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], from.Addr().AsSlice())
	copy(b[16:20], to.Addr().AsSlice())
	tcp := packet.TCPHeader(b[20:40])
	tcp.SetSrcPort(from.Port())
	tcp.SetDstPort(to.Port())
	tcp.SetDataOffset(20)
	tcp.SetFlags(flags)
	copy(b[40:], payload)
	var addr windivert.Address
	binary.LittleEndian.PutUint32(addr[16:], iface)
	binary.LittleEndian.PutUint32(addr[20:], 1234)
	return capture.Packet{Data: b, Dir: dir, Reinject: addr}
}

func TestDiscordPacketTraceCorrelatesAndRedacts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		trace := &discordPacketTrace{
			logger: slog.New(slog.NewTextHandler(&logs, nil)), tun: true, excluded: 30,
			flows: make(map[discordPacketKey]*discordPacketSample),
		}
		key := discordPacketKey{netip.MustParseAddrPort("192.168.1.7:50403"), netip.MustParseAddrPort("162.159.1.2:443")}
		trace.observe(traceTestPacket(key, true, 24, packet.FlagSYN|packet.FlagACK, nil), time.Now())
		trace.track(key, "gateway.discord.gg", time.Now())
		hello := traceTestPacket(key, false, 9, packet.FlagACK, []byte{22, 3, 3, 0, 10, 1})
		trace.observe(hello, time.Now())
		trace.decision(hello, "gateway.discord.gg", "0123456789abcdef0123456789abcdef", "applied")
		trace.observe(traceTestPacket(key, true, 24, packet.FlagACK, []byte{22, 3, 3, 0, 10, 2}), time.Now())
		trace.observe(traceTestPacket(key, true, 12, packet.FlagRST, nil), time.Now())

		key.local = netip.AddrPortFrom(key.local.Addr(), 50404)
		trace.track(key, "updates.discord.com", time.Now())
		trace.observe(traceTestPacket(key, false, 30, packet.FlagACK, []byte{22, 3}), time.Now())
		time.Sleep(discordPacketTraceWindow)
		synctest.Wait()
		got := logs.String()
		for _, want := range []string{
			"host=gateway.discord.gg mode=direct_with_tun src=v4#1 port=50403 hello_if=9/1234 engine=applied strategy=0123456789abcdef0123456789abcdef",
			"synack_if=24/1234 reply=server_hello reply_if=24/1234 rst_if=12/1234 rst_ttl=51",
			"host=updates.discord.com mode=direct_with_tun src=v4#1 port=50404 hello_if=30/1234 engine=excluded_interface strategy=-",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in %s", want, got)
			}
		}
		if strings.Contains(got, "192.168.1.7") || strings.Contains(got, "162.159.1.2") || strings.Count(got, discordPacketTraceMessage) != 2 {
			t.Fatalf("unexpected log rows or exposed address: %s", got)
		}
	})
}

func TestDiscordPacketTraceCapsSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		trace := &discordPacketTrace{logger: slog.New(slog.NewTextHandler(&logs, nil)), flows: make(map[discordPacketKey]*discordPacketSample)}
		for i := range discordPacketTraceLimit + 3 {
			key := discordPacketKey{netip.MustParseAddrPort("[2001:db8::1]:49000"), netip.MustParseAddrPort("[2001:db8::2]:443")}
			key.local = netip.AddrPortFrom(key.local.Addr(), key.local.Port()+uint16(i))
			trace.track(key, "discord.com", time.Now())
		}
		trace.close()
		time.Sleep(discordPacketTraceWindow)
		synctest.Wait()
		got := logs.String()
		if count := strings.Count(got, "mode=direct src=v6#1"); count != discordPacketTraceLimit ||
			strings.Contains(got, "2001:db8") || !strings.Contains(got, "engine=client_hello_not_observed") {
			t.Fatalf("unexpected no-TUN diagnostic samples: %s", got)
		}
	})
}

type blockedTraceWriter struct{ started, release chan struct{} }

func (w blockedTraceWriter) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return len(p), nil
}

func TestDiscordPacketTraceLogDoesNotHoldLock(t *testing.T) {
	for _, via := range []string{"timer", "close"} {
		t.Run(via, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				writer := blockedTraceWriter{started: make(chan struct{}), release: make(chan struct{})}
				defer close(writer.release)
				trace := &discordPacketTrace{
					logger: slog.New(slog.NewTextHandler(writer, nil)),
					flows:  make(map[discordPacketKey]*discordPacketSample),
				}
				key := discordPacketKey{netip.MustParseAddrPort("192.168.1.7:50403"), netip.MustParseAddrPort("162.159.1.2:443")}
				trace.track(key, "discord.com", time.Now())
				if via == "close" {
					go trace.close()
				}
				<-writer.started
				if !trace.mu.TryLock() {
					t.Fatal("trace mutex held while the log writer is blocked")
				}
				trace.mu.Unlock()
			})
		})
	}
}
