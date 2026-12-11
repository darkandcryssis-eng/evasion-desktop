package inbound

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/hops"
	"github.com/fitting-1c/evasion/internal/packet"
)

func Run(ctx context.Context, src capture.PacketSource, table *hops.Table, onRST func(remote netip.AddrPort, localPort uint16)) error {
	var rst func(netip.AddrPort, uint16, uint8)
	if onRST != nil {
		rst = func(remote netip.AddrPort, localPort uint16, _ uint8) { onRST(remote, localPort) }
	}
	return RunObserved(ctx, src, table, rst, nil)
}

// RunObserved — Run с TTL входящих RST и SYN-ACK: по разнице TTL видно, что
// сброс прислал не сервер, а фильтр провайдера на пути.
func RunObserved(ctx context.Context, src capture.PacketSource, table *hops.Table, onRST func(remote netip.AddrPort, localPort uint16, ttl uint8), onSynAck func(remote netip.Addr, ttl uint8)) error {
	return RunObservedWithMSS(ctx, src, table, onRST, onSynAck, nil)
}

// RunObservedWithMSS расширяет RunObserved наблюдением TCP MSS из входящих SYN-ACK.
func RunObservedWithMSS(
	ctx context.Context,
	src capture.PacketSource,
	table *hops.Table,
	onRST func(remote netip.AddrPort, localPort uint16, ttl uint8),
	onSynAck func(remote netip.Addr, ttl uint8),
	onSynAckMSS func(remote netip.AddrPort, localPort uint16, mss uint16),
) error {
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
		ObservePacket(pkt, table, onRST, onSynAck, onSynAckMSS)
	}
}

// ObservePacket обрабатывает один входящий TCP-пакет (SYN-ACK / RST):
// обновляет таблицу хопов, уведомляет о SYN-ACK TTL, SYN-ACK MSS и RST.
// Вынесено для переиспользования из единого inbound-наблюдателя.
func ObservePacket(
	pkt capture.Packet,
	table *hops.Table,
	onRST func(remote netip.AddrPort, localPort uint16, ttl uint8),
	onSynAck func(remote netip.Addr, ttl uint8),
	onSynAckMSS func(remote netip.AddrPort, localPort uint16, mss uint16),
) {
	if pkt.Dir != core.DirectionInbound {
		return
	}
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoTCP {
		return
	}
	tcp, ok := d.TCP(pkt.Data)
	if !ok {
		return
	}
	ip, ok := sourceAddr(d, pkt.Data)
	if !ok {
		return
	}
	flags := tcp.Flags()
	if flags&(packet.FlagSYN|packet.FlagACK) == packet.FlagSYN|packet.FlagACK {
		if ttl, ok := packetTTL(d, pkt.Data); ok {
			if table != nil {
				table.Observe(ip, ttl)
			}
			if onSynAck != nil {
				onSynAck(ip, ttl)
			}
		}
		if onSynAckMSS != nil {
			if mss, err := tcp.MSS(); err == nil && mss > 0 {
				onSynAckMSS(netip.AddrPortFrom(ip, tcp.SrcPort()), tcp.DstPort(), mss)
			}
		}
	}
	if flags&packet.FlagRST != 0 && onRST != nil {
		ttl, _ := packetTTL(d, pkt.Data)
		onRST(netip.AddrPortFrom(ip, tcp.SrcPort()), tcp.DstPort(), ttl)
	}
}

func sourceAddr(d packet.Dissection, data []byte) (netip.Addr, bool) {
	switch d.Version {
	case packet.Version4:
		h, ok := d.IPv4(data)
		if !ok {
			return netip.Addr{}, false
		}
		addr, ok := netip.AddrFromSlice(h.Src())
		return addr.Unmap(), ok
	case packet.Version6:
		h, ok := d.IPv6(data)
		if !ok {
			return netip.Addr{}, false
		}
		addr, ok := netip.AddrFromSlice(h.Src())
		return addr, ok
	default:
		return netip.Addr{}, false
	}
}

func packetTTL(d packet.Dissection, data []byte) (uint8, bool) {
	switch d.Version {
	case packet.Version4:
		h, ok := d.IPv4(data)
		if ok {
			return h.TTL(), true
		}
	case packet.Version6:
		h, ok := d.IPv6(data)
		if ok {
			return h.HopLimit(), true
		}
	}
	return 0, false
}
