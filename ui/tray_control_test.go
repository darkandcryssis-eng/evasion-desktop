package main

import (
	"strings"
	"testing"
)

func TestTrayPanelFitsMonitorWorkArea(t *testing.T) {
	for _, tt := range []struct {
		name string
		x, y int32
		work trayRect
	}{
		{"bottom-right", 1910, 1040, trayRect{0, 0, 1920, 1040}},
		{"left-monitor", -1910, 1040, trayRect{-1920, 0, 0, 1040}},
		{"top-taskbar", 950, 40, trayRect{0, 40, 1920, 1080}},
		{"small-display", 100, 200, trayRect{0, 0, 320, 400}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := placeTrayPanel(tt.x, tt.y, 272, 252, 8, tt.work)
			if r.Left < tt.work.Left || r.Top < tt.work.Top || r.Right > tt.work.Right || r.Bottom > tt.work.Bottom || r.Right <= r.Left || r.Bottom <= r.Top {
				t.Fatalf("invalid bounds %+v", r)
			}
		})
	}
}

func TestTrayDPIFitsWholeDesign(t *testing.T) {
	for _, work := range []trayRect{{0, 0, 1920, 1040}, {-1280, 0, 0, 680}, {0, 40, 1024, 600}, {0, 0, 320, 400}} {
		for _, requested := range []int32{96, 120, 144, 192, 288, 384} {
			dpi := trayDPIForWorkArea(requested, work)
			if dpi <= 0 || dpi > requested {
				t.Fatalf("invalid fitted DPI %d for %d on %+v", dpi, requested, work)
			}
			px := func(n int32) int32 { return (n*dpi + 48) / 96 }
			r := placeTrayPanel(work.Right, work.Bottom, px(trayPanelWidth), px(trayPanelHeight), px(trayShadow+trayWorkMargin), work)
			if r.Right-r.Left != px(trayPanelWidth) || r.Bottom-r.Top != px(trayPanelHeight) {
				t.Fatalf("DPI %d on %+v: design cropped to %+v", requested, work, r)
			}
			if r.Left-px(trayShadow) < work.Left || r.Top-px(trayShadow) < work.Top || r.Right+px(trayShadow) > work.Right || r.Bottom+px(trayShadow) > work.Bottom {
				t.Fatalf("DPI %d on %+v: shadow outside work area: %+v", requested, work, r)
			}
			for id, box := range trayBoxes {
				if px(int32(box.X+box.W)) > r.Right-r.Left || px(int32(box.Y+box.H)) > r.Bottom-r.Top {
					t.Fatalf("DPI %d on %+v: control %d outside popup", requested, work, id)
				}
			}
		}
	}
	if got := trayDPIForWorkArea(96, trayRect{0, 0, 1920, 1040}); got != 96 {
		t.Fatalf("ordinary display unexpectedly scaled to %d DPI", got)
	}
}

func TestTrayPreferencesValidateAndRefresh(t *testing.T) {
	a := NewApp()
	refreshes := 0
	a.tray.refresh = func() { refreshes++ }
	opts := StartOptions{Voice: "off", Quic: "block", Observe: true}
	if err := a.SetTrayPreferences("black", opts, "sakura"); err != nil {
		t.Fatal(err)
	}
	if !a.tray.dark || a.tray.options != opts || refreshes != 1 {
		t.Fatal("preferences not applied")
	}
	if err := a.SetTrayPreferences("invalid", opts, ""); err == nil {
		t.Fatal("invalid theme accepted")
	}
	if err := a.SetTrayPreferences("light", StartOptions{}, ""); err == nil {
		t.Fatal("invalid options accepted")
	}
}

func TestTrayCloseBeforeNativeWindowIsReady(t *testing.T) {
	c := newTrayControl()
	c.close()
	closed := false
	c.attach(func() { t.Error("closed popup opened") }, func() {}, func() {}, func() { closed = true })
	if !closed || c.show() {
		t.Fatal("late native window did not close")
	}
	c.detach()
}

func TestTrayDiagnosticsKeepFailureStage(t *testing.T) {
	result := trayDiagnosticSummary([]ServiceDiagnostic{{ID: "telegram", Status: "ok"}, {ID: "discord-api", Status: "fail", Steps: []ServiceStep{{ID: "dns", Status: "ok"}, {ID: "tls", Status: "fail"}}}, {ID: "discord-gateway", Status: "ok"}})
	if !strings.Contains(result, "Telegram отвечает") || !strings.Contains(result, "Discord: TLS") {
		t.Fatal(result)
	}
}

func TestMissingTrayDiagnosticsAreNotReportedAsHealthy(t *testing.T) {
	if strings.Contains(trayDiagnosticSummary(nil), "отвечает") {
		t.Fatal("missing results reported as healthy")
	}
}
