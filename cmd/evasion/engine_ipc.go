package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"os"
	"time"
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
	if len(targets) == 0 {
		targets = []string{"example.com", "ya.ru"}
	}
	go reportEngineConnectivity(ctx, os.Stdout, 60*time.Second, 2*time.Second, func(ctx context.Context) bool {
		var d tls.Dialer
		return checkControlTargets(ctx, d.DialContext, targets)
	})
}

func reportEngineConnectivity(ctx context.Context, w io.Writer, limit, retry time.Duration, check func(context.Context) bool) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for ctx.Err() == nil {
		if check(ctx) && ctx.Err() == nil {
			_ = sendEngineMessage(w, engineOnline, nil)
			return
		}
		if !sleepCtx(ctx, retry) {
			return
		}
	}
}
