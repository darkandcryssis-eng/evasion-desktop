package quic

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestQUICv2RoundtripExtractPeekSplitReorder(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	const wantSNI = "www.youtube.com"

	dgram, ok := BuildClientInitialV2(wantSNI, dcid)
	if !ok {
		t.Fatal("BuildClientInitialV2 failed")
	}
	if ver, ok := IsClientInitial(dgram); !ok || ver != Version2 {
		t.Fatalf("IsClientInitial = (%#x, %v), want (%#x, true)", ver, ok, Version2)
	}
	if got, ok := ExtractSNI(dgram); !ok || got != wantSNI {
		t.Fatalf("ExtractSNI(v2) = (%q, %v), want (%q, true)", got, ok, wantSNI)
	}
	if got, ok := PeekSNI(dgram); !ok || got != wantSNI {
		t.Fatalf("PeekSNI(v2) = (%q, %v), want (%q, true)", got, ok, wantSNI)
	}

	// SplitClientInitialInSNI должен сохранить QUIC v2 в обеих частях и
	// собираться Reassembler обратно в исходный SNI.
	parts, ok := SplitClientInitialInSNI(dgram)
	if !ok || len(parts) != 2 {
		t.Fatalf("SplitClientInitialInSNI(v2) failed: ok=%v len=%d", ok, len(parts))
	}
	for i, part := range parts {
		if ver, ok := IsClientInitial(part); !ok || ver != Version2 {
			t.Fatalf("part[%d] version = (%#x, %v), want QUIC v2", i, ver, ok)
		}
	}
	r := NewReassembler()
	now := time.Unix(1000, 0)
	if sni, ok := r.Offer(parts[0], now); ok || sni != "" {
		t.Fatalf("first split part should be pending, got (%q, %v)", sni, ok)
	}
	if sni, ok := r.Offer(parts[1], now); !ok || sni != wantSNI {
		t.Fatalf("reassembled QUIC v2 SNI = (%q, %v), want (%q, true)", sni, ok, wantSNI)
	}

	// RewriteInitialReorder должен сохранить длину и версию QUIC v2, а сервер
	// (ExtractSNI) по-прежнему собирает исходный SNI.
	rewritten, ok := RewriteInitialReorder(dgram)
	if !ok {
		t.Fatal("RewriteInitialReorder(v2) failed")
	}
	if len(rewritten) != len(dgram) {
		t.Fatalf("rewritten length %d != original %d", len(rewritten), len(dgram))
	}
	if bytes.Equal(rewritten, dgram) {
		t.Fatal("rewritten QUIC v2 datagram must differ from original")
	}
	if ver, ok := IsClientInitial(rewritten); !ok || ver != Version2 {
		t.Fatalf("rewritten version = (%#x, %v), want QUIC v2", ver, ok)
	}
	if got, ok := ExtractSNI(rewritten); !ok || got != wantSNI {
		t.Fatalf("ExtractSNI(rewritten v2) = (%q, %v), want (%q, true)", got, ok, wantSNI)
	}
}

func TestQUICv2HeaderTypeValidation(t *testing.T) {
	// В QUIC v2 (RFC 9369 §3.2) тип Initial — 0b01 (0xD0..0xDF), а 0b00 — Retry.
	v2Retry := []byte{0xc0, 0x6b, 0x33, 0x43, 0xcf, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}
	if _, ok := IsClientInitial(v2Retry); ok {
		t.Fatal("QUIC v2 packet type 0b00 must not be treated as Initial")
	}
	v2Initial := []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}
	if ver, ok := IsClientInitial(v2Initial); !ok || ver != Version2 {
		t.Fatalf("QUIC v2 Initial not recognized: (%#x, %v)", ver, ok)
	}
	// В QUIC v1 тип 0b01 — 0-RTT, не Initial.
	v1ZeroRTT := []byte{0xd0, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}
	if _, ok := IsClientInitial(v1ZeroRTT); ok {
		t.Fatal("QUIC v1 0-RTT packet must not be treated as Initial")
	}
}

func TestQUICRewriteMultiDatagramAndCoalesced(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dgram, ok := BuildClientInitialV2("discord.com", dcid)
	if !ok {
		t.Fatal("BuildClientInitialV2 failed")
	}
	parts, ok := SplitClientInitialInSNI(dgram)
	if !ok {
		t.Fatal("SplitClientInitialInSNI failed")
	}
	// Вторая датаграмма многопакетного Initial несёт CRYPTO с offset > 0:
	// RewriteInitialReorder должен уметь переупорядочивать и её, не меняя длину.
	re0, ok0 := RewriteInitialReorder(parts[0])
	re1, ok1 := RewriteInitialReorder(parts[1])
	if !ok0 || !ok1 {
		t.Fatalf("RewriteInitialReorder on split parts failed: ok0=%v ok1=%v", ok0, ok1)
	}
	r := NewReassembler()
	now := time.Unix(2000, 0)
	_, _ = r.Offer(re0, now)
	if sni, ok := r.Offer(re1, now); !ok || sni != "discord.com" {
		t.Fatalf("reassembled reordered multi-datagram QUIC v2 = (%q, %v)", sni, ok)
	}

	// Склеенная (coalesced) датаграмма: Initial + хвост (например, 0-RTT).
	hdr, ok := parseInitialHeader(parts[0])
	if !ok {
		t.Fatal("parseInitialHeader failed")
	}
	tail := make([]byte, 32)
	binary.BigEndian.PutUint32(tail[1:5], Version2)
	tail[0] = 0xe0 // Handshake/tail marker
	coalesced := append(append([]byte(nil), parts[0][:hdr.pnOffset+hdr.length]...), tail...)
	reCoal, ok := RewriteInitialReorder(coalesced)
	if !ok {
		t.Fatal("RewriteInitialReorder on coalesced datagram failed")
	}
	if len(reCoal) != len(coalesced) {
		t.Fatalf("coalesced length changed: %d != %d", len(reCoal), len(coalesced))
	}
	if !bytes.Equal(reCoal[len(reCoal)-len(tail):], tail) {
		t.Fatal("coalesced trailing packet was corrupted")
	}
}
