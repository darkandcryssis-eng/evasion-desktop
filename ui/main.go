// Evasion UI — десктопная оболочка движка evasion.
//
// Оболочка несёт движок внутри себя (payload/), распаковывает его рядом с
// Evasion.exe и управляет им как подпроцессом; подробности — app.go.
package main

import (
	"embed"
	"log"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

const (
	mainWindowWidth  = 1032
	mainWindowHeight = 738
	mainCornerRadius = 29 // logical pixels
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	args := os.Args[1:]
	if len(args) != 0 && args[0] == updateWatchFlag {
		exe, err := currentExecutable()
		if err == nil {
			err = watchUpdatedCopy(exe, args[1:])
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if !waitForPreviousCopy(args) {
		log.Fatal("previous Evasion instance is still running")
	}
	app := NewApp()
	for _, arg := range args {
		if arg == updateRolledBackFlag {
			app.updates.change(func(s *UpdateState) {
				s.Error = "Новая версия не подтвердила готовность движка; восстановлена предыдущая версия."
			})
			break
		}
	}
	err := wails.Run(&options.App{
		Title:            "Evasion",
		Width:            mainWindowWidth,
		Height:           mainWindowHeight,
		MinWidth:         mainWindowWidth,
		MinHeight:        mainWindowHeight,
		MaxWidth:         mainWindowWidth,
		MaxHeight:        mainWindowHeight,
		DisableResize:    true,
		Frameless:        true,
		StartHidden:      false,
		BackgroundColour: &options.RGBA{R: 5, G: 5, B: 6, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets},
		Windows: &windows.Options{
			WebviewIsTransparent:              true,
			WindowIsTranslucent:               true,
			BackdropType:                      windows.None,
			DisableFramelessWindowDecorations: true,
		},
		OnStartup:     app.startup,
		OnDomReady:    configureWindowCorners,
		OnShutdown:    app.shutdown,
		OnBeforeClose: app.beforeClose,
		Bind:          []interface{}{app},
		// Один экземпляр: вторая копия завершается, а запущенная поднимает окно.
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId:               "com.evasion.ui.single-instance",
			OnSecondInstanceLaunch: app.onSecondInstance,
		},
	})
	if err == nil {
		err = app.updateExitError()
	}
	if err != nil {
		log.Fatal(err)
	}
}
