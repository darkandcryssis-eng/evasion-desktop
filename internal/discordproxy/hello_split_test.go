package discordproxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// Настоящий ClientHello, разрезанный на две записи, сервер TLS обязан принять.
func TestSplitHelloKeepsHandshake(t *testing.T) {
	const host = "gateway.discord.gg"
	clientSide, proxySide := net.Pipe()
	go func() {
		_ = tls.Client(clientSide, &tls.Config{ServerName: host, InsecureSkipVerify: true}).Handshake()
	}()
	_ = proxySide.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(proxySide)
	raw, _ := r.Peek(5)
	size := int(raw[3])<<8 | int(raw[4])
	out, err := splitHello(r, host)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != size+10 {
		t.Fatalf("ожидалось две записи на %d байт, получено %d", size+10, len(out))
	}
	first := 5 + (int(out[3])<<8 | int(out[4]))
	if bytes.Contains(out[:first], []byte(host)) || bytes.Contains(out[first:], []byte(host)) {
		t.Fatal("имя узла целиком осталось в одной записи")
	}

	a, b := net.Pipe()
	got := make(chan string, 1)
	go func() {
		srv := tls.Server(b, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got <- h.ServerName
			return nil, nil
		}})
		_ = srv.Handshake()
		_ = b.Close()
	}()
	go func() { _, _ = a.Write(out) }()
	select {
	case name := <-got:
		if name != host {
			t.Fatalf("сервер прочитал имя %q", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("сервер не собрал ClientHello")
	}
}

func TestSplitHelloLeavesOtherStreams(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\n\r\n")
	r := bufio.NewReader(bytes.NewReader(data))
	out, err := splitHello(r, "discord.com")
	if err != nil || out != nil {
		t.Fatalf("не TLS: %v %v", out, err)
	}
	rest, _ := r.Peek(len(data))
	if !bytes.Equal(rest, data) {
		t.Fatal("поток клиента изменён")
	}
}
