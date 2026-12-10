package tgproxy

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-srvCh
	if c2 == nil {
		c1.Close()
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	return c1, c2
}

func TestFakeTLSHandshakeAndFraming(t *testing.T) {
	secret := make([]byte, 16)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	now := time.Unix(1750000000, 0)
	clock := func() time.Time { return now }

	c1, c2 := tcpPair(t)

	srvErr := make(chan error, 1)
	srvConnCh := make(chan net.Conn, 1)
	go func() {
		var peek [3]byte
		if _, err := io.ReadFull(c2, peek[:]); err != nil {
			srvErr <- err
			return
		}
		if !isFakeTLSHello(peek[:]) {
			srvErr <- io.ErrUnexpectedEOF
			return
		}
		sc, err := acceptFakeTLS(c2, peek[:], secret, clock)
		if err != nil {
			srvErr <- err
			return
		}
		srvConnCh <- sc
		srvErr <- nil
	}()

	cc, err := dialFakeTLS(c1, secret, "web.telegram.org", clock)
	if err != nil {
		t.Fatalf("dialFakeTLS failed: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("acceptFakeTLS failed: %v", err)
	}
	sc := <-srvConnCh

	// Test multi-record framing (> 16384 bytes) in both directions.
	payload := make([]byte, 25000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(sc, buf); err != nil {
			readDone <- nil
			return
		}
		readDone <- buf
	}()
	if _, err := cc.Write(payload); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	got := <-readDone
	if !bytes.Equal(got, payload) {
		t.Fatal("server read payload mismatch")
	}

	reply := []byte("mtproto-faketls-ok")
	go func() { _, _ = sc.Write(reply) }()
	gotReply := make([]byte, len(reply))
	if _, err := io.ReadFull(cc, gotReply); err != nil {
		t.Fatalf("client read reply failed: %v", err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("reply mismatch: %q", gotReply)
	}
}

func TestFakeTLSRejectsBadSecretAndSkew(t *testing.T) {
	secret := make([]byte, 16)
	wrong := make([]byte, 16)
	wrong[0] = 0xff
	now := time.Unix(1750000000, 0)

	c1, c2 := tcpPair(t)

	errCh := make(chan error, 1)
	go func() {
		var peek [3]byte
		_, _ = io.ReadFull(c2, peek[:])
		_, err := acceptFakeTLS(c2, peek[:], wrong, func() time.Time { return now })
		_ = c2.Close()
		errCh <- err
	}()
	_, _ = dialFakeTLS(c1, secret, "web.telegram.org", func() time.Time { return now })
	if err := <-errCh; err == nil {
		t.Fatal("acceptFakeTLS accepted wrong secret")
	}

	c3, c4 := tcpPair(t)
	go func() {
		var peek [3]byte
		_, _ = io.ReadFull(c4, peek[:])
		_, err := acceptFakeTLS(c4, peek[:], secret, func() time.Time { return now.Add(2 * time.Hour) })
		_ = c4.Close()
		errCh <- err
	}()
	_, _ = dialFakeTLS(c3, secret, "web.telegram.org", func() time.Time { return now })
	if err := <-errCh; err == nil {
		t.Fatal("acceptFakeTLS accepted stale timestamp")
	}
}

func TestFakeTLSSecretFormat(t *testing.T) {
	got := FakeTLSSecret("00112233445566778899aabbccddeeff", "web.telegram.org")
	want := "ee00112233445566778899aabbccddeeff7765622e74656c656772616d2e6f7267"
	if got != want {
		t.Fatalf("FakeTLSSecret = %q, want %q", got, want)
	}
}

func mockMTProtoPeer(t *testing.T) peer {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		init := make([]byte, 64)
		if _, err := io.ReadFull(server, init); err != nil {
			return
		}
		dec := ctr(init[8:40], init[40:56])
		rev := reverse(init[8:56])
		enc := ctr(rev[:32], rev[32:])
		plain := make([]byte, 64)
		dec.XORKeyStream(plain, init)

		sr := &cipher.StreamReader{S: dec, R: server}
		_, size, err := readPacketHeader(sr, 0xef)
		if err != nil {
			return
		}
		req := make([]byte, size)
		if _, err := io.ReadFull(sr, req); err != nil {
			return
		}
		if len(req) < 40 {
			return
		}
		resp := make([]byte, 40)
		binary.LittleEndian.PutUint32(resp[16:20], 20)
		binary.LittleEndian.PutUint32(resp[20:24], 0x05162463)
		copy(resp[24:40], req[24:40])

		var frame bytes.Buffer
		frame.WriteByte(byte(len(resp) / 4))
		frame.Write(resp)
		encBytes := make([]byte, frame.Len())
		enc.XORKeyStream(encBytes, frame.Bytes())
		_, _ = server.Write(encBytes)
	}()
	return &tcpPeer{Conn: client}
}

func TestPerDCMessagesMediaAndIPv6CheckRoutes(t *testing.T) {
	started := time.Now()
	r := newRouter(func(ctx context.Context, c route) (peer, error) {
		return mockMTProtoPeer(t), nil
	}, false)
	defer r.pool.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	statuses := r.checkRoutes(ctx)
	summary := SummarizeDCHealth(statuses, started)
	if len(summary) != 5 {
		t.Fatalf("SummarizeDCHealth returned %d DCs, want 5", len(summary))
	}
	for _, dc := range summary {
		if !dc.MessagesOK {
			t.Errorf("DC%d MessagesOK = false, want true", dc.DC)
		}
		if !dc.MediaOK {
			t.Errorf("DC%d MediaOK = false, want true", dc.DC)
		}
		if !dc.IPv6OK {
			t.Errorf("DC%d IPv6OK = false, want true", dc.DC)
		}
	}
}
