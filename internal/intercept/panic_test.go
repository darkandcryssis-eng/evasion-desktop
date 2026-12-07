package intercept

import (
	"context"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/proxy"
)

func TestRunRecoversPacketPanicAndGoesTransparent(t *testing.T) {
	hello := packetV4(t, helloPayload, core.DirectionOutbound)
	other := packetV4(t, []byte("plain"), core.DirectionOutbound)
	src := capture.NewSyntheticSource(hello, other)
	sink := &capture.SyntheticSink{}
	prov := fakeProvider{matchSNI: "blocked.example", sel: proxy.Selection{Strategy: fragStrategy(5), ID: core.StrategyID("frag")}}
	panicking := func([]byte) (string, []core.CutPoint, bool) { panic("bad hello") }

	e := buildEngine(t, src, sink, panicking, prov)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !e.Transparent() || !e.Panicked() {
		t.Fatalf("transparent=%v panicked=%v, want both true", e.Transparent(), e.Panicked())
	}
	sent := sink.Sent()
	if len(sent) != 2 {
		t.Fatalf("forwarded %d packets, want 2 (panicking packet passes as is)", len(sent))
	}
	if string(sent[0].Data) != string(hello.Data) {
		t.Fatal("panicking packet was modified")
	}
}

type panicSource struct{}

func (panicSource) Recv() (capture.Packet, error) { panic("driver bug") }

func TestRunTurnsSourcePanicIntoError(t *testing.T) {
	e := buildEngine(t, panicSource{}, &capture.SyntheticSink{}, fixedParser("x"), fakeProvider{})
	err := e.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "driver bug") {
		t.Fatalf("Run error = %v, want source panic", err)
	}
}
