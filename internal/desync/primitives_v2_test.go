package desync

import (
	"bytes"
	"testing"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/strategy"
)

func TestHostFakeSplitAllFoolingsAndReassembly(t *testing.T) {
	payload := []byte("0123456789__youtube.com__TAIL_BYTES")
	// "youtube.com" is at [12:23], inside_sld at 16 ("yout" | "ube.com")
	cuts := []core.CutPoint{
		{Kind: core.CutBeforeSNI, Offset: 12},
		{Kind: core.CutInsideSLD, Offset: 16},
		{Kind: core.CutInsideSNI, Offset: 17},
		{Kind: core.CutAfterSNI, Offset: 23},
	}

	foolings := []string{"badsum", "auto_ttl", "badseq", "badack", "datanoack", "md5sig", "tcp_ts"}
	for _, fool := range foolings {
		t.Run(fool, func(t *testing.T) {
			raw := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"host_fake_split","params":{"host":"www.google.com","mid":"inside_sld","order":"reverse","fooling":"` + fool + `","after_fake":true}}}]}`
			s, err := strategy.Unmarshal([]byte(raw), strategy.DefaultLimits())
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			plan, err := BuildPlan(s, Input{
				Direction:     core.DirectionOutbound,
				Payload:       payload,
				Ordinal:       1,
				IsClientHello: true,
				Cuts:          cuts,
			})
			if err != nil {
				t.Fatalf("BuildPlan: %v", err)
			}
			// Expect: prefix (real), fake1 (fake), real SNI part2, real SNI part1, fake2 (fake), suffix (real)
			if len(plan.Ops) != 6 {
				t.Fatalf("ops=%d want 6", len(plan.Ops))
			}
			if plan.Ops[1].Kind != OpSendFake || plan.Ops[4].Kind != OpSendFake {
				t.Fatalf("expected fakes at indices 1 and 4")
			}
			if len(plan.Ops[1].Payload) != len("youtube.com") {
				t.Fatalf("fake host len=%d want %d", len(plan.Ops[1].Payload), len("youtube.com"))
			}
			if plan.Ops[1].StreamOffset != 12 {
				t.Fatalf("fake host offset=%d want 12", plan.Ops[1].StreamOffset)
			}
			// Reassemble real ops by StreamOffset and confirm exact original payload!
			reassembled := make([]byte, len(payload))
			for _, op := range plan.Ops {
				if op.Kind == OpSendReal {
					copy(reassembled[op.StreamOffset:], op.Payload)
				}
			}
			if !bytes.Equal(reassembled, payload) {
				t.Fatalf("reassembled=%q want %q", reassembled, payload)
			}
			if fool == "md5sig" && !plan.Ops[1].InsertMD5Sig {
				t.Fatal("md5sig fooling must set InsertMD5Sig")
			}
		})
	}
}

func TestMultiSplitAndMultiDisorder(t *testing.T) {
	payload := []byte("AAAAA_BBBBB_CCCCC_DDDDD")
	cuts := []core.CutPoint{
		{Kind: core.CutRecordHeader, Offset: 5},
		{Kind: core.CutBeforeSNI, Offset: 11},
		{Kind: core.CutInsideSLD, Offset: 17},
	}

	raw := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"multisplit","params":{"proto":"tcp","cuts":["record_header","before_sni","inside_sld"],"order":"reverse","delay_ms":5}}}]}`
	s, err := strategy.Unmarshal([]byte(raw), strategy.DefaultLimits())
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	plan, err := BuildPlan(s, Input{
		Direction:     core.DirectionOutbound,
		Payload:       payload,
		Ordinal:       1,
		IsClientHello: true,
		Cuts:          cuts,
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Ops) != 4 {
		t.Fatalf("ops=%d want 4", len(plan.Ops))
	}
	// Reverse order: offsets should strictly descend: 17, 11, 5, 0
	wantOffsets := []int{17, 11, 5, 0}
	reassembled := make([]byte, len(payload))
	for i, op := range plan.Ops {
		if op.StreamOffset != wantOffsets[i] {
			t.Fatalf("op[%d].StreamOffset=%d want %d", i, op.StreamOffset, wantOffsets[i])
		}
		if i > 0 && op.DelayBefore == 0 {
			t.Fatalf("op[%d] missing delay", i)
		}
		copy(reassembled[op.StreamOffset:], op.Payload)
	}
	if !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembled=%q want %q", reassembled, payload)
	}

	// Uniform parts mode
	rawParts := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"multisplit","params":{"proto":"ip","parts":4,"order":"forward"}}}]}`
	s2, err := strategy.Unmarshal([]byte(rawParts), strategy.DefaultLimits())
	if err != nil {
		t.Fatalf("Unmarshal parts: %v", err)
	}
	plan2, err := BuildPlan(s2, Input{
		Direction:     core.DirectionOutbound,
		Payload:       payload,
		Ordinal:       1,
		IsClientHello: true,
	})
	if err != nil {
		t.Fatalf("BuildPlan parts: %v", err)
	}
	if len(plan2.Ops) != 4 {
		t.Fatalf("parts ops=%d want 4", len(plan2.Ops))
	}
	for i, op := range plan2.Ops {
		if op.Frame != FrameIPFragment {
			t.Fatalf("op[%d].Frame=%s want ip_fragment", i, op.Frame)
		}
	}
}
