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
	reserve, stop, err := startSiteReserve(ctx, "127.0.0.1:0", t.TempDir(), []string{"instagram.com"}, []string{"www.youtube.com", "googlevideo.com"}, false, &fakePAC{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if reserve == nil || len(reserve.youtube) == 0 {
		t.Fatal("резерв YouTube не включён")
	}
	listen := reserve.listen
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + listen + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "discord") {
		t.Fatalf("сценарий прокси уводит Discord: %s", body)
	}
	req, _ := http.NewRequest(http.MethodConnect, "http://"+listen, nil)
	req.Host = "discord.com:443"
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("прокси резерва открыл соединение к Discord")
		}
	}
}

// DoT резерва DNS (порт 853) доходит до DNS-набора резерва, а не
// отсекается проверкой порта прокси.
func TestSiteReserveAdmitsDoTBootstrap(t *testing.T) {
	reserve, stop, err := startSiteReserve(t.Context(), "127.0.0.1:0", t.TempDir(), []string{"instagram.com"}, nil, false, &fakePAC{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client := &http.Client{Timeout: 5 * time.Second}
	status := func(target string) int {
		req, _ := http.NewRequest(http.MethodConnect, "http://"+reserve.listen, nil)
		req.Host = target
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Туннель не поднят: запрос дошёл до dialDNS и получил 502, а не 403.
	if got := status("1.1.1.1:853"); got != http.StatusBadGateway {
		t.Fatalf("DoT резерва DNS: status=%d, want 502", got)
	}
	if got := status("9.9.9.9:853"); got != http.StatusForbidden {
		t.Fatalf("посторонний DoT пропущен: status=%d", got)
	}
}
