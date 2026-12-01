package discordproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeClosesRelaysOnAcceptError(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream, peer := net.Pipe()
	defer peer.Close()
	s := &Server{Dial: func(context.Context, string, string) (net.Conn, error) {
		return upstream, nil
	}}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	client, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(client, "CONNECT gateway.discord.gg:443 HTTP/1.1\r\nHost: gateway.discord.gg:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", response.StatusCode)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after the listener closed")
	}
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("relay read after Serve returned = %v, want EOF", err)
	}
}

func TestConnectRespondsAfterRequestDeadlineExpiresDuringDial(t *testing.T) {
	for _, tt := range []struct {
		name string
		code int
	}{
		{name: "upstream ready", code: http.StatusOK},
		{name: "upstream failed", code: http.StatusBadGateway},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, proxy := net.Pipe()
			defer client.Close()
			upstream, peer := net.Pipe()
			defer peer.Close()
			defer upstream.Close()
			s := &Server{Passthrough: func(context.Context, string, string) (net.Conn, error) {
				_ = proxy.SetWriteDeadline(time.Now().Add(-time.Second))
				if tt.code == http.StatusBadGateway {
					return nil, errors.New("upstream unreachable")
				}
				return upstream, nil
			}}
			go s.handle(context.Background(), proxy)
			_ = client.SetDeadline(time.Now().Add(time.Second))
			target := "www.instagram.com:443"
			if _, err := fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.code {
				t.Fatalf("CONNECT status = %d, want %d", resp.StatusCode, tt.code)
			}
		})
	}
}
