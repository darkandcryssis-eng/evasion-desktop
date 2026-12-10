package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/fitting-1c/evasion/internal/windivert"
)

type engineMessageType string

const (
	engineIPCVersion                   = 1
	engineStarted    engineMessageType = "interception_ready"
	engineOnline     engineMessageType = "connectivity_ready"
)

type engineMessage struct {
	Version int               `json:"version"`
	Type    engineMessageType `json:"type"`
	Info    *interceptInfo    `json:"info,omitempty"`
}

func sendEngineMessage(w io.Writer, kind engineMessageType, info *interceptInfo) error {
	return json.NewEncoder(w).Encode(engineMessage{Version: engineIPCVersion, Type: kind, Info: info})
}

func engineIPCEnabled() bool { return os.Getenv("EVASION_ENGINE_IPC") == "1" }

func announceInterception(ctx context.Context, info interceptInfo, jsonOut bool, targets []string) {
	if !engineIPCEnabled() {
		emitInterceptInfo(os.Stdout, info, jsonOut)
		return
	}
	if sendEngineMessage(os.Stdout, engineStarted, &info) != nil {
		return
	}
	go reportEngineConnectivity(ctx, os.Stdout, 60*time.Second, 2*time.Second, tlsConnectivity(targets))
}

func tlsConnectivity(targets []string) func(context.Context) bool {
	if len(targets) == 0 {
		targets = []string{"example.com", "ya.ru"}
	}
	return func(ctx context.Context) bool {
		var d tls.Dialer
		return checkControlTargets(ctx, d.DialContext, targets)
	}
}

func runUpdateProbe(ctx context.Context, targets []string) error {
	driver, err := windivert.Open("false")
	if err != nil {
		return err
	}
	defer driver.Close()
	if err := sendEngineMessage(os.Stdout, engineStarted, &interceptInfo{Filter: "false"}); err != nil {
		return err
	}
	return reportEngineConnectivity(ctx, os.Stdout, 60*time.Second, 2*time.Second, tlsConnectivity(targets))
}

func reportEngineConnectivity(ctx context.Context, w io.Writer, limit, retry time.Duration, check func(context.Context) bool) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for ctx.Err() == nil {
		if check(ctx) && ctx.Err() == nil {
			return sendEngineMessage(w, engineOnline, nil)
		}
		if !sleepCtx(ctx, retry) {
			break
		}
	}
	return ctx.Err()
}
