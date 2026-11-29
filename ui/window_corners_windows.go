package main

import (
	"context"
	"fmt"
	"unsafe"

	wr "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

var windowDPI = trayUser.NewProc("GetDpiForWindow")

func configureWindowCorners(ctx context.Context) {
	wr.WindowExecJS(ctx, fmt.Sprintf("document.documentElement.style.setProperty('--window-corner-radius', '%dpx')", mainCornerRadius))
	hwnd := mainWindow()
	if hwnd == 0 {
		return
	}
	// The WebView reports physical size changes after Windows applies the new DPI.
	const event = "evasion:window-bounds"
	wr.EventsOff(ctx, event)
	wr.EventsOn(ctx, event, func(...interface{}) {
		if keepWindowSize(hwnd) {
			roundWindow(hwnd)
		}
	})
	lockWindowSize(hwnd)
	keepWindowSize(hwnd)
	roundWindow(hwnd)
}

// Размер окна неизменен: без кнопки «развернуть» Windows не разворачивает окно ни
// двойным щелчком по шапке, ни Win+↑, ни притягиванием к краю экрана.
func lockWindowSize(hwnd uintptr) {
	const (
		gwlStyle       = -16
		wsMaximizeBox  = 0x00010000
		swpNoSize      = 0x0001
		swpNoMove      = 0x0002
		swpNoZOrder    = 0x0004
		swpNoActivate  = 0x0010
		swpFrameChange = 0x0020
	)
	style := trayU("GetWindowLongPtrW", hwnd, trayInt(gwlStyle))
	if style&wsMaximizeBox == 0 {
		return
	}
	trayU("SetWindowLongPtrW", hwnd, trayInt(gwlStyle), style&^wsMaximizeBox)
	trayU("SetWindowPos", hwnd, 0, 0, 0, 0, 0, swpNoSize|swpNoMove|swpNoZOrder|swpNoActivate|swpFrameChange)
}

// fixedSize — размер окна в логических пикселях (96 dpi), снятый при первом показе.
var fixedSize struct{ w, h int32 }

// keepWindowSize возвращает окно к его размеру, если его всё же развернули или
// растянули (например, программой для раскладки окон). false — окно ещё
// восстанавливается из развёрнутого, скругление поставит следующий вызов.
func keepWindowSize(hwnd uintptr) bool {
	const (
		swRestore     = 9
		swpNoMove     = 0x0002
		swpNoZOrder   = 0x0004
		swpNoActivate = 0x0010
	)
	if trayU("IsIconic", hwnd) != 0 {
		return true
	}
	if trayU("IsZoomed", hwnd) != 0 {
		trayU("ShowWindow", hwnd, swRestore)
		return false
	}
	var bounds windows.Rect
	if trayU("GetWindowRect", hwnd, uintptr(unsafe.Pointer(&bounds))) == 0 {
		return true
	}
	width, height := int64(bounds.Right-bounds.Left), int64(bounds.Bottom-bounds.Top)
	dpi := int64(96)
	if windowDPI.Find() == nil {
		if value, _, _ := windowDPI.Call(hwnd); value != 0 {
			dpi = int64(value)
		}
	}
	if fixedSize.w == 0 {
		if width > 0 && height > 0 {
			fixedSize.w, fixedSize.h = int32(width*96/dpi), int32(height*96/dpi)
		}
		return true
	}
	wantW, wantH := int64(fixedSize.w)*dpi/96, int64(fixedSize.h)*dpi/96
	if abs64(width-wantW) > 2 || abs64(height-wantH) > 2 {
		trayU("SetWindowPos", hwnd, 0, 0, 0, uintptr(wantW), uintptr(wantH), swpNoMove|swpNoZOrder|swpNoActivate)
	}
	return true
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func roundWindow(hwnd uintptr) {
	var bounds windows.Rect
	if trayU("IsIconic", hwnd) != 0 || trayU("GetWindowRect", hwnd, uintptr(unsafe.Pointer(&bounds))) == 0 {
		return
	}
	width, height := bounds.Right-bounds.Left, bounds.Bottom-bounds.Top
	if width <= 0 || height <= 0 {
		return
	}
	dpi := uintptr(96)
	if windowDPI.Find() == nil {
		if value, _, _ := windowDPI.Call(hwnd); value != 0 {
			dpi = value
		}
	}
	diameter := (2*mainCornerRadius*dpi + 48) / 96
	// WebView2 paints the antialiased curve. Keep the binary hit region two
	// physical pixels outside it so it cannot cut through a blended edge.
	const pad = 2
	region := trayG("CreateRoundRectRgn", trayInt(-pad), trayInt(-pad), uintptr(width+pad+1), uintptr(height+pad+1), diameter, diameter)
	if region == 0 {
		return
	}
	rect := trayG("CreateRectRgn", 0, 0, uintptr(width), uintptr(height))
	if rect == 0 {
		trayG("DeleteObject", region)
		return
	}
	const rgnAnd = 1
	clipped := trayG("CombineRgn", region, region, rect, rgnAnd)
	trayG("DeleteObject", rect)
	if clipped == 0 || trayU("SetWindowRgn", hwnd, region, 1) == 0 {
		// On success Windows owns the region.
		trayG("DeleteObject", region)
	}
}
