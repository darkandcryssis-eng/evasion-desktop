package packetexec

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sort"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/executor"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/strategy"
)

// ipv6FragHeaderLen — длина заголовка расширения фрагментации IPv6 (RFC 8200 §4.5).
const ipv6FragHeaderLen = 8

type fragRange struct {
	start       int
	end         int
	orderRank   int
	delayBefore time.Duration
}

type ipFragItem struct {
	op   desync.Op
	rank int
}

// SendIPFragments собирает операции одного IP-пакета с FrameIPFragment в единый
// сегмент TCP (с единой контрольной суммой TCP по полной нагрузке), разрезает
// L4 на выровненные по 8 байт IP-фрагменты (IPv4 RFC 791 или IPv6 RFC 8200) и
// отправляет их в порядке и с паузами, заданными планом.
func (c *Conn) SendIPFragments(ctx context.Context, ops []desync.Op) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ops) == 0 {
		return nil
	}

	sorted := make([]ipFragItem, len(ops))
	for i, op := range ops {
		sorted[i] = ipFragItem{op: op, rank: i}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].op.StreamOffset != sorted[j].op.StreamOffset {
			return sorted[i].op.StreamOffset < sorted[j].op.StreamOffset
		}
		return sorted[i].rank < sorted[j].rank
	})

	// Разбиваем на непрерывные участки потока (в норме один участок; разрыв
	// возможен, если средняя часть была отброшена ActionDrop).
	for runStart := 0; runStart < len(sorted); {
		runEnd := runStart + 1
		expectedEnd := sorted[runStart].op.StreamOffset + len(sorted[runStart].op.Payload)
		for runEnd < len(sorted) && sorted[runEnd].op.StreamOffset == expectedEnd {
			expectedEnd += len(sorted[runEnd].op.Payload)
			runEnd++
		}
		if err := c.emitIPFragRun(ctx, sorted[runStart:runEnd]); err != nil {
			return err
		}
		runStart = runEnd
	}
	return nil
}

func (c *Conn) emitIPFragRun(ctx context.Context, run []ipFragItem) error {
	base := run[0].op
	minOff := base.StreamOffset
	totalPayload := 0
	for _, item := range run {
		totalPayload += len(item.op.Payload)
	}
	fullPayload := make([]byte, 0, totalPayload)
	for _, item := range run {
		fullPayload = append(fullPayload, item.op.Payload...)
	}

	var edits []strategy.TamperParams
	var insertMD5, insertIPv6Ext bool
	if base.Kind == desync.OpSendFake {
		edits = base.Edits
		insertMD5 = base.InsertMD5Sig
		insertIPv6Ext = base.InsertIPv6HopByHop
	}

	out, d, err := c.buildSegment(fullPayload, minOff, edits, insertMD5, insertIPv6Ext)
	if err != nil {
		return err
	}

	l4 := out[d.L4Off:]
	cuts := computeIPFragCuts(len(l4), d.L4Len, minOff, run)

	bounds := make([]int, 0, len(cuts)+2)
	bounds = append(bounds, 0)
	bounds = append(bounds, cuts...)
	bounds = append(bounds, len(l4))

	frags := make([]fragRange, 0, len(bounds)-1)
	for i := 0; i < len(bounds)-1; i++ {
		start, end := bounds[i], bounds[i+1]
		rank, delay := matchFragOrder(start, end, d.L4Len, minOff, run)
		frags = append(frags, fragRange{
			start:       start,
			end:         end,
			orderRank:   rank,
			delayBefore: delay,
		})
	}

	// Сохраняем порядок отправки из плана (например, reverse -> старший фрагмент первым).
	sort.SliceStable(frags, func(i, j int) bool {
		if frags[i].orderRank != frags[j].orderRank {
			return frags[i].orderRank < frags[j].orderRank
		}
		return frags[i].start < frags[j].start
	})

	switch d.Version {
	case packet.Version4:
		return c.sendIPv4Fragments(ctx, out, d, l4, frags, edits)
	case packet.Version6:
		return c.sendIPv6Fragments(ctx, out, d, l4, frags)
	default:
		return fmt.Errorf("packetexec: неизвестная версия IP для фрагментации")
	}
}

// computeIPFragCuts вычисляет выровненные по 8 байт границы IP-фрагментов в
// координатах L4 (заголовок TCP + полная нагрузка).
func computeIPFragCuts(l4Len, tcpHdrLen, minOff int, run []ipFragItem) []int {
	if l4Len <= 8 {
		return nil
	}
	maxCut := ((l4Len - 1) / 8) * 8
	if maxCut < 8 {
		return nil
	}
	// Сохраняем весь TCP-заголовок в первом фрагменте (RFC 1858 / RFC 8200),
	// если пакет достаточно велик.
	minPreferred := ((tcpHdrLen + 7) / 8) * 8

	var cuts []int
	for i := 1; i < len(run); i++ {
		relPayload := run[i].op.StreamOffset - minOff
		raw := tcpHdrLen + relPayload
		aligned := (raw / 8) * 8
		if aligned < minPreferred && minPreferred <= maxCut {
			aligned = minPreferred
		}
		if aligned < 8 {
			aligned = 8
		}
		if aligned > maxCut {
			aligned = maxCut
		}
		cuts = append(cuts, aligned)
	}

	if len(cuts) == 0 {
		// Одиночная операция с FrameIPFragment: режем на 2 фрагмента.
		cut := minPreferred
		if cut > maxCut {
			cut = ((l4Len / 2) / 8) * 8
			if cut < 8 {
				cut = 8
			}
		}
		if cut <= maxCut {
			cuts = append(cuts, cut)
		}
	}

	sort.Ints(cuts)
	uniq := cuts[:0]
	for _, cut := range cuts {
		if len(uniq) == 0 || uniq[len(uniq)-1] != cut {
			uniq = append(uniq, cut)
		}
	}
	return uniq
}

func matchFragOrder(start, end, tcpHdrLen, minOff int, run []ipFragItem) (int, time.Duration) {
	// Точка в координатах нагрузки (для первого фрагмента, начинающегося с TCP-заголовка,
	// берём его правый край внутри нагрузки, если он туда заходит).
	probe := (start + end) / 2
	if probe < tcpHdrLen && end > tcpHdrLen {
		probe = tcpHdrLen
	}
	for _, item := range run {
		opStart := tcpHdrLen + (item.op.StreamOffset - minOff)
		opEnd := opStart + len(item.op.Payload)
		if probe >= opStart && probe < opEnd {
			return item.rank, item.op.DelayBefore
		}
	}
	return run[0].rank, run[0].op.DelayBefore
}

func (c *Conn) sendIPv4Fragments(ctx context.Context, out []byte, d packet.Dissection, l4 []byte, frags []fragRange, edits []strategy.TamperParams) error {
	ipID := packet.IPv4Header(out[:d.L3Len]).ID()
	if ipID == 0 {
		ipID = randomNonZeroUint16()
	}

	for _, fr := range frags {
		if err := waitDelay(ctx, fr.delayBefore); err != nil {
			return err
		}
		fragData := l4[fr.start:fr.end]
		pkt := make([]byte, d.L3Len+len(fragData))
		copy(pkt[:d.L3Len], out[:d.L3Len])
		copy(pkt[d.L3Len:], fragData)

		ih := packet.IPv4Header(pkt[:d.L3Len])
		ih.SetTotalLen(uint16(len(pkt)))
		ih.SetID(ipID)
		ih.SetFragOffset(uint16(fr.start / 8))
		flags := uint8(0) // DF=0
		if fr.end < len(l4) {
			flags = 0x01 // MF=1
		}
		ih.SetFlags(flags)
		ih.RecomputeChecksum()

		for i := range edits {
			if edits[i].Field == strategy.FieldIPv4Checksum {
				ih.SetChecksum(uint16(applyValue(edits[i], uint64(ih.Checksum()))))
			}
		}

		if err := c.sink.Send(capture.Packet{Data: pkt, Dir: c.dir, Reinject: c.reinject}); err != nil {
			return err
		}
		c.sent = true
	}
	return nil
}

func (c *Conn) sendIPv6Fragments(ctx context.Context, out []byte, d packet.Dissection, l4 []byte, frags []fragRange) error {
	nextHdrOff, origNext, err := ipv6LastNextHeaderOffset(out, d.L4Off)
	if err != nil {
		return err
	}
	fragID := randomNonZeroUint32()

	for _, fr := range frags {
		if err := waitDelay(ctx, fr.delayBefore); err != nil {
			return err
		}
		fragData := l4[fr.start:fr.end]
		pkt := make([]byte, d.L4Off+ipv6FragHeaderLen+len(fragData))
		copy(pkt[:d.L4Off], out[:d.L4Off])
		pkt[nextHdrOff] = byte(packet.ProtoFragment)

		fh := pkt[d.L4Off : d.L4Off+ipv6FragHeaderLen]
		fh[0] = byte(origNext)
		fh[1] = 0
		offAndM := uint16(fr.start/8) << 3
		if fr.end < len(l4) {
			offAndM |= 1 // M flag
		}
		binary.BigEndian.PutUint16(fh[2:4], offAndM)
		binary.BigEndian.PutUint32(fh[4:8], fragID)

		copy(pkt[d.L4Off+ipv6FragHeaderLen:], fragData)
		packet.IPv6Header(pkt[:ipv6FixedHeaderLen]).SetPayloadLen(uint16(len(pkt) - ipv6FixedHeaderLen))

		if err := c.sink.Send(capture.Packet{Data: pkt, Dir: c.dir, Reinject: c.reinject}); err != nil {
			return err
		}
		c.sent = true
	}
	return nil
}

// ipv6LastNextHeaderOffset находит смещение байта NextHeader в последнем
// заголовке нефрагментируемой части IPv6 (фиксированном или расширении),
// непосредственно предшествующем L4.
func ipv6LastNextHeaderOffset(buf []byte, l4Off int) (int, packet.Protocol, error) {
	if l4Off < ipv6FixedHeaderLen || l4Off > len(buf) {
		return 0, 0, fmt.Errorf("packetexec: некорректное смещение L4 (%d) для IPv6", l4Off)
	}
	nextOff := 6 // ipv6NextHdrOff
	nextProto := packet.Protocol(buf[nextOff])
	off := ipv6FixedHeaderLen
	for off < l4Off {
		switch nextProto {
		case packet.ProtoHopByHop, packet.ProtoRouting, packet.ProtoDestOpts:
			if off+2 > l4Off {
				return 0, 0, fmt.Errorf("packetexec: усечённый заголовок расширения IPv6")
			}
			extLen := (int(buf[off+1]) + 1) * 8
			if off+extLen > l4Off {
				return 0, 0, fmt.Errorf("packetexec: некорректная длина заголовка расширения IPv6")
			}
			nextOff = off
			nextProto = packet.Protocol(buf[off])
			off += extLen
		case packet.ProtoFragment:
			if off+ipv6FragHeaderLen > l4Off {
				return 0, 0, fmt.Errorf("packetexec: усечённый заголовок фрагментации IPv6")
			}
			nextOff = off
			nextProto = packet.Protocol(buf[off])
			off += ipv6FragHeaderLen
		default:
			return 0, 0, fmt.Errorf("packetexec: неожиданный заголовок IPv6 (%d) до L4", nextProto)
		}
	}
	return nextOff, nextProto, nil
}

func waitDelay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	}
}

func randomNonZeroUint16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint16(b[:])
	if v == 0 {
		return 0x4242
	}
	return v
}

func randomNonZeroUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint32(b[:])
	if v == 0 {
		return 0x42424242
	}
	return v
}

var _ executor.IPFragmentConn = (*Conn)(nil)
