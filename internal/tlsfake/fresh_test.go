package tlsfake

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"testing"
)

func TestFreshClientHelloSharesAndGREASE(t *testing.T) {
	for _, tc := range []struct {
		budget int
		hybrid bool
	}{{568, false}, {681, false}, {1400, true}} {
		greaseGroups := map[uint16]bool{}
		sizes := map[int]bool{}
		for range 24 {
			const host = "www.google.com"
			record, ok := FreshClientHello(host, tc.budget, true)
			if !ok || len(record) > tc.budget {
				t.Fatalf("budget %d: ok=%v, size=%d", tc.budget, ok, len(record))
			}
			if sni, err := parseSNI(record); err != nil || sni != host {
				t.Fatalf("SNI=%q err=%v", sni, err)
			}
			body := record[9:]
			off := helloExtensionsOffset(body)
			if size := binary.BigEndian.Uint16(body[off-2:]); int(size) != len(body)-off {
				t.Fatalf("extension vector length %d for %d bytes", size, len(body)-off)
			}
			extensions := make(map[uint16][]byte)
			for ext := body[off:]; len(ext) > 0; {
				id, size := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
				if _, duplicate := extensions[id]; duplicate {
					t.Fatalf("duplicate extension %04x", id)
				}
				extensions[id] = ext[4 : 4+size]
				ext = ext[4+size:]
			}
			groups := extensions[10]
			if binary.BigEndian.Uint16(groups[2:]) != uint16(x25519MLKEM) {
				t.Fatal("hybrid group is not first")
			}
			grease := binary.BigEndian.Uint16(groups[4:])
			if grease&0x0f0f != 0x0a0a || byte(grease>>8) != byte(grease) {
				t.Fatalf("invalid GREASE group %04x", grease)
			}
			greaseGroups[grease] = true
			shares := make(map[uint16][]byte)
			for ks := extensions[51][2:]; len(ks) > 0; {
				id, size := binary.BigEndian.Uint16(ks), int(binary.BigEndian.Uint16(ks[2:]))
				shares[id] = ks[4 : 4+size]
				ks = ks[4+size:]
			}
			if len(shares[grease]) != 1 {
				t.Fatal("invalid GREASE share")
			}
			hybrid := shares[uint16(x25519MLKEM)]
			if tc.hybrid {
				if len(shares) != 2 || len(hybrid) != hybridLength {
					t.Fatal("invalid hybrid share")
				}
				if _, err := mlkem.NewEncapsulationKey768(hybrid[:mlkem.EncapsulationKeySize768]); err != nil {
					t.Fatal(err)
				}
			} else if len(shares) != 2 || len(hybrid) != 0 || len(shares[uint16(x25519)]) != 32 {
				t.Fatal("invalid compact ClientHello key shares")
			}
			if pad := extensions[paddingType]; !bytes.Equal(pad, make([]byte, len(pad))) {
				t.Fatal("TLS padding is not all-zero")
			}
			sizes[len(record)] = true
		}
		if len(greaseGroups) < 2 || len(sizes) < 2 {
			t.Fatalf("budget %d: did not vary GREASE and record size", tc.budget)
		}
	}
}
