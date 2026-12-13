package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseWindowsProxyServer(t *testing.T) {
	for _, tc := range []struct {
		value, scheme, address string
	}{
		{"proxy.test:3128", "http", "proxy.test:3128"},
		{"HTTP=other.test:8080; HTTPS=proxy.test:443", "http", "proxy.test:443"},
		{"http=127.0.0.1:8080;socks=127.0.0.1:1080", "socks5", "127.0.0.1:1080"},
		{"socks5=other.test:1080; https=proxy.test:443", "http", "proxy.test:443"},
		{"socks=other.test:1080; proxy.test:3128", "http", "proxy.test:3128"},
		{"socks=proxy.test:1080", "socks5", "proxy.test:1080"},
		{"http://proxy.test:3128", "http", "proxy.test:3128"},
		{"https://proxy.test:8443", "https", "proxy.test:8443"},
		{"socks5://[::1]:1080", "socks5", "[::1]:1080"},
		{"https=broken; socks=proxy.test:1080", "socks5", "proxy.test:1080"},
		{"", "", ""},
		{"ftp=proxy.test:21; https=proxy.test:0", "", ""},
		{"http://proxy.test:3128/proxy.pac", "", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			got, ok := parseWindowsProxyServer(tc.value)
			if got != (windowsProxyEndpoint{tc.scheme, tc.address}) || ok != (tc.address != "") {
				t.Fatalf("parseWindowsProxyServer(%q) = %+v, %v", tc.value, got, ok)
			}
		})
	}
}

func TestDiscordWatchServerForeignProxyAndFallback(t *testing.T) {
	const target = "gateway.discord.gg:443"
	var reject, silent atomic.Bool
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			t.Errorf("foreign proxy request = %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if reject.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n\r\n")
		if !silent.Load() {
			_, _ = rw.WriteString("foreign")
		}
		_ = rw.Flush()
		_, _ = io.Copy(io.Discard, rw)
	}))
	defer foreign.Close()
	var direct atomic.Int32
	fallback := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != target {
			t.Errorf("fallback address = %q", addr)
		}
		direct.Add(1)
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			_, _ = io.WriteString(peer, "direct!")
			_, _ = io.Copy(io.Discard, peer)
		}()
		return client, nil
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	picker := newDiscordAddrPicker(fallback, logger)
	picker.settle()
	split := newHelloSplit(logger)
	var state discordForeignProxy
	initial := proxyVPN{manual: foreign.URL}
	state.update(initial)
	server := newDiscordWatchServer(&state, picker, fallback, split, logger)
	server.StatsFile = ""
	server.NoReply = 50 * time.Millisecond
	splitCalls := atomic.Int32{}
	server.SplitHello = func(string) bool { splitCalls.Add(1); return false }
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	request := func(want string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("Discord CONNECT = %v, %v", resp, err)
		}
		if want == "" {
			_, _ = io.WriteString(conn, "client data")
			if _, err := r.ReadByte(); err != io.EOF {
				t.Fatalf("silent foreign CONNECT did not close: %v", err)
			}
			return
		}
		data := make([]byte, len(want))
		if _, err := io.ReadFull(r, data); err != nil || string(data) != want {
			t.Fatalf("relay = %q, %v; want %q", data, err, want)
		}
	}

	request("foreign")
	silent.Store(true)
	request("")
	split.mu.Lock()
	stalls := len(split.hosts)
	split.mu.Unlock()
	if direct.Load() != 0 || splitCalls.Load() != 0 || len(picker.wake) != 0 || stalls != 0 {
		t.Fatal("foreign proxy connection used the direct path or its hooks")
	}
	reject.Store(true)
	request("direct!")
	updated := make(chan struct{}, 1)
	go watchProxyVPN(ctx, initial, func() proxyVPN { return proxyVPN{} }, time.Millisecond, func(v proxyVPN) {
		state.update(v)
		updated <- struct{}{}
	})
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("proxy disable was not observed")
	}
	reject.Store(false)
	silent.Store(false)
	request("direct!")
	if got := direct.Load(); got != 2 {
		t.Fatalf("direct calls = %d; want 2", got)
	}
}

func TestDiscordForeignProxySOCKS5(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const target = "gateway.discord.gg"
	errs := make(chan error, 1)
	go func() {
		errs <- func() error {
			c, err := ln.Accept()
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			expect := func(want string) error {
				got := make([]byte, len(want))
				_, err := io.ReadFull(c, got)
				if err != nil || string(got) != want {
					return fmt.Errorf("SOCKS got %q, %v; want %q", got, err, want)
				}
				return nil
			}
			if err := expect("\x05\x01\x00"); err != nil {
				return err
			}
			if _, err := io.WriteString(c, "\x05\x00"); err != nil {
				return err
			}
			if err := expect("\x05\x01\x00\x03" + string(byte(len(target))) + target + "\x01\xbb"); err != nil {
				return err
			}
			_, err = io.WriteString(c, "\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00OK")
			return err
		}()
	}()
	var state discordForeignProxy
	state.update(proxyVPN{manual: "socks=" + ln.Addr().String()})
	c, err := state.dial(func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected direct fallback")
	})(t.Context(), "tcp", target+":443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, 2)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "OK" {
		t.Fatalf("SOCKS relay = %q, %v", got, err)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}
