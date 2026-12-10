package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Резерв WARP для YouTube, Instagram и Threads поднимается без прокси Discord
// и Discord не обслуживает.
func TestMetaProxyRunsWithoutDiscord(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mp, err := startMetaProxy(ctx, "127.0.0.1:0", []string{"instagram.com"}, []string{"www.youtube.com", "googlevideo.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mp.Close()
	if mp.Meta == nil || len(mp.Meta.youtube) == 0 {
		t.Fatal("резерв YouTube не включён")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + mp.Listen + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "discord") {
		t.Fatalf("сценарий прокси уводит Discord: %s", body)
	}
	req, _ := http.NewRequest(http.MethodConnect, "http://"+mp.Listen, nil)
	req.Host = "discord.com:443"
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("прокси резерва открыл соединение к Discord")
		}
	}
}
