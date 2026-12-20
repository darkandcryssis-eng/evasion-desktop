package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildTestQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDNSProxyUDPAndTCPSuccessAndServFail(t *testing.T) {
	var failNext atomic.Bool
	srv, err := Start(context.Background(), Options{
		Listen: "127.0.0.1:0",
		Exchange: func(_ context.Context, query []byte) ([]byte, error) {
			if failNext.Load() {
				return nil, errors.New("upstream unreachable")
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(query); err != nil {
				return nil, err
			}
			msg.Response = true
			msg.RCode = dnsmessage.RCodeSuccess
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  msg.Questions[0].Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{142, 250, 74, 14}},
			}}
			return msg.Pack()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. UDP query -> A record
	q := buildTestQuery(t, 0x1234, "youtube.com.")
	uc, err := net.DialTimeout("udp", srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var ans dnsmessage.Message
	if err := ans.Unpack(buf[:n]); err != nil || ans.ID != 0x1234 || len(ans.Answers) != 1 {
		t.Fatalf("unexpected UDP reply: err=%v id=%x answers=%d", err, ans.ID, len(ans.Answers))
	}

	// 2. TCP query -> A record
	tc, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	var lp [2]byte
	binary.BigEndian.PutUint16(lp[:], uint16(len(q)))
	if _, err := tc.Write(append(lp[:], q...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tc, lp[:]); err != nil {
		t.Fatal(err)
	}
	tbuf := make([]byte, binary.BigEndian.Uint16(lp[:]))
	if _, err := io.ReadFull(tc, tbuf); err != nil {
		t.Fatal(err)
	}
	var tans dnsmessage.Message
	if err := tans.Unpack(tbuf); err != nil || tans.ID != 0x1234 || len(tans.Answers) != 1 {
		t.Fatalf("unexpected TCP reply: err=%v id=%x answers=%d", err, tans.ID, len(tans.Answers))
	}

	// 3. Upstream error -> clean SERVFAIL with matching ID
	failNext.Store(true)
	q2 := buildTestQuery(t, 0x5678, "example.com.")
	if _, err := uc.Write(q2); err != nil {
		t.Fatal(err)
	}
	n, err = uc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var failAns dnsmessage.Message
	if err := failAns.Unpack(buf[:n]); err != nil || failAns.ID != 0x5678 || failAns.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL: err=%v id=%x rcode=%v", err, failAns.ID, failAns.RCode)
	}
}

func TestDNSProxyRejectsNonLoopback(t *testing.T) {
	if _, err := Start(context.Background(), Options{Listen: "0.0.0.0:5353"}); err == nil {
		t.Fatal("non-loopback listen address must be rejected")
	}
}
