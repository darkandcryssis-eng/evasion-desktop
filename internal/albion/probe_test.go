package albion

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeLogin отвечает как сервер входа Photon; pings — сколько пингов подтвердить.
func fakeLogin(t *testing.T, handshake bool, pings int) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			d, err := parseDatagram(buf[:n])
			if err != nil {
				continue
			}
			for _, c := range d.commands {
				ack := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, c.seq), d.sentTime)
				out := appendHeader(nil, 0, 1, 0, d.challenge)
				switch {
				case c.kind == cmdConnect && handshake:
					out[3] = 2
					out = appendCommand(out, cmdAck, 0, 0, ack)
					out = appendCommand(out, cmdVerifyConnect, 1, 1, append([]byte{0x12, 0x34}, make([]byte, 30)...))
				case c.kind == cmdPing && d.peer == 0x1234 && pings > 0:
					pings--
					out = appendCommand(out, cmdAck, 0, 0, ack)
				default:
					continue
				}
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func tcpPort(t *testing.T, open bool) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if open {
		t.Cleanup(func() { l.Close() })
	} else {
		l.Close()
	}
	return port
}

func testOptions(udp, tcp int) Options {
	return Options{
		Timeout: 150 * time.Millisecond, Attempts: 2, Pings: 4, Interval: time.Millisecond, UDPPort: udp, TCPPort: tcp,
		Resolve: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil },
	}
}

func TestProbeRegion(t *testing.T) {
	region := Region{ID: "test", LoginHost: "login.test", KnownIP: "127.0.0.1"}
	for name, tc := range map[string]struct {
		handshake bool
		pings     int
		tcp       bool
		verdict   string
	}{
		"open":        {true, 4, false, VerdictOpen},
		"throttled":   {true, 1, false, VerdictThrottled},
		"udp blocked": {false, 0, true, VerdictUDPBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			o := testOptions(fakeLogin(t, tc.handshake, tc.pings), tcpPort(t, tc.tcp))
			got := Check(context.Background(), []Region{region}, o)[0]
			if got.Verdict != tc.verdict || got.UDP.Handshake != tc.handshake || got.UDP.PingsAcked != tc.pings || got.TCP.Open != tc.tcp {
				t.Fatalf("got %+v", got)
			}
			if got.DNSFailed || got.DNSChanged {
				t.Fatalf("dns flags: %+v", got)
			}
		})
	}
}

func TestRefusedTCPMeansAddressIsReachable(t *testing.T) {
	region := Region{ID: "test", LoginHost: "login.test", KnownIP: "127.0.0.1"}
	o := testOptions(fakeLogin(t, false, 0), tcpPort(t, false))
	got := Check(context.Background(), []Region{region}, o)[0]
	if !got.TCP.Refused || got.TCP.Open || got.Verdict != VerdictUDPBlocked {
		t.Fatalf("got %+v", got)
	}
}

func TestSilentRegionIsBlockedOnlyNextToReachableOne(t *testing.T) {
	results := []Result{{UDP: UDPResult{Handshake: true, PingsSent: 8, PingsAcked: 8}}, {}}
	Classify(results)
	if results[0].Verdict != VerdictOpen || results[1].Verdict != VerdictBlocked {
		t.Fatalf("got %s, %s", results[0].Verdict, results[1].Verdict)
	}
	alone := []Result{{}}
	Classify(alone)
	if alone[0].Verdict != VerdictUnknown {
		t.Fatalf("got %s", alone[0].Verdict)
	}
}

func TestDNSFallbackAndChange(t *testing.T) {
	region := Region{ID: "test", LoginHost: "login.test", KnownIP: "127.0.0.1"}
	o := testOptions(fakeLogin(t, true, 4), tcpPort(t, false))
	o.Resolve = func(context.Context, string) ([]string, error) { return nil, context.DeadlineExceeded }
	if got := Check(context.Background(), []Region{region}, o)[0]; !got.DNSFailed || got.Addr != "127.0.0.1" || got.Verdict != VerdictOpen {
		t.Fatalf("fallback: %+v", got)
	}
	o.Resolve = func(context.Context, string) ([]string, error) { return []string{"127.0.0.2"}, nil }
	if got := Check(context.Background(), []Region{region}, o)[0]; !got.DNSChanged || got.Addr != "127.0.0.2" {
		t.Fatalf("changed: %+v", got)
	}
}

func TestParseDatagramRejectsTruncated(t *testing.T) {
	good := connectPacket(1, 2)
	if d, err := parseDatagram(good); err != nil || len(d.commands) != 1 || d.commands[0].kind != cmdConnect || d.challenge != 2 {
		t.Fatalf("good: %+v %v", d, err)
	}
	for _, n := range []int{0, 11, 20, len(good) - 1} {
		if _, err := parseDatagram(good[:n]); err == nil {
			t.Fatalf("accepted %d bytes", n)
		}
	}
}
