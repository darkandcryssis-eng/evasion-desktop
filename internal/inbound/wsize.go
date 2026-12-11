package inbound

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
)

// WSizeConfig configures narrow inbound SYN-ACK TCP window clamping.
// Clamping the server's advertised window in SYN-ACK forces the local TCP stack
// to fragment outgoing ClientHello/request bytes into small segments.
type WSizeConfig struct {
	// Window is the maximum advertised TCP window written into SYN-ACK (0 disables).
	Window uint16
	// ScaleFactor optionally clamps the TCP Window Scale option (0..14); negative leaves it untouched.
	ScaleFactor int
	// Match optionally limits clamping to selected remote IPs. Nil matches all captured SYN-ACKs.
	Match func(remote netip.Addr) bool
}

// ApplySynAckWSize clamps TCP Window (and optionally Window Scale) in place on
// an inbound SYN-ACK packet and recomputes the TCP checksum.
func ApplySynAckWSize(buf []byte, cfg WSizeConfig) (bool, error) {
	if cfg.Window == 0 {
		return false, nil
	}
	d, err := packet.Dissect(buf)
	if err != nil || d.Truncated || d.Fragment || d.Protocol != packet.ProtoTCP {
		return false, nil
	}
	th, ok := d.TCP(buf)
	if !ok {
		return false, nil
	}
	if th.Flags()&(packet.FlagSYN|packet.FlagACK) != packet.FlagSYN|packet.FlagACK {
		return false, nil
	}
	if cfg.Match != nil {
		src, ok := sourceAddr(d, buf)
		if !ok || !cfg.Match(src) {
			return false, nil
		}
	}

	modified := false
	if th.Window() > cfg.Window {
		th.SetWindow(cfg.Window)
		modified = true
	}
	if cfg.ScaleFactor >= 0 && cfg.ScaleFactor <= 14 {
		if curScale, err := th.WindowScale(); err == nil && int(curScale) > cfg.ScaleFactor {
			if err := th.SetWindowScale(uint8(cfg.ScaleFactor)); err == nil {
				modified = true
			}
		}
	}
	if !modified {
		return false, nil
	}
	if !d.RecomputeChecksums(buf) {
		return false, errors.New("inbound: wsize checksum recompute failed")
	}
	return true, nil
}

// RunWSize runs a narrow inbound SYN-ACK capture/reinject loop applying wsize.
// Caller must open a narrow WinDivert handle (e.g. inbound and tcp and tcp.Syn and tcp.Ack ...).
func RunWSize(ctx context.Context, src capture.PacketSource, sink capture.PacketSink, cfg WSizeConfig) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		pkt, err := src.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if pkt.Dir == core.DirectionInbound && cfg.Window > 0 {
			cp := append([]byte(nil), pkt.Data...)
			if changed, err := ApplySynAckWSize(cp, cfg); err == nil && changed {
				pkt.Data = cp
				if addr, ok := pkt.Reinject.(interface{ WithFinalTCPChecksums() any }); ok {
					pkt.Reinject = addr.WithFinalTCPChecksums()
				}
			}
		}
		if err := sink.Send(pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}
