package tgproxy

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type terminalReadPeer struct {
	peer
	readFailed chan struct{}
}

func TestQuickAckAndUnsolicitedFrameDoNotClearReplay(t *testing.T) {
	v := vectors(t)[0]
	init, secret := unhex(t, v.ClientInit), unhex(t, v.Secret)
	h, err := readHandshake(bytes.NewReader(init), secret)
	if err != nil {
		t.Fatal(err)
	}
	firstFrame := unhex(t, v.Plain)
	quickAck := []byte{0x81, 2, 3, 4}
	if h.protocol != 0xef {
		quickAck = []byte{1, 2, 3, 0x84}
	}
	unsolicited := append([]byte(nil), firstFrame...)
	unsolicited[len(unsolicited)-1] ^= 1
	firstRoute := routesFor(h.dc, h.media)[0]
	backup := routesFor(h.dc, h.media)[1]
	pendingAtBackup := make(chan []byte, 1)
	var primary, secondary atomic.Bool
	s, err := New(Options{Secret: secret, Dial: func(_ context.Context, c route) (peer, error) {
		isPrimary := c.id == firstRoute.id && primary.CompareAndSwap(false, true)
		if !isPrimary && (c.id != backup.id || !primary.Load() || !secondary.CompareAndSwap(false, true)) {
			return nil, io.EOF
		}
		local, remote := net.Pipe()
		go func() {
			defer remote.Close()
			_ = remote.SetDeadline(time.Now().Add(3 * time.Second))
			header := make([]byte, 64)
			if _, err := io.ReadFull(remote, header); err != nil {
				return
			}
			dec := ctr(header[8:40], header[40:56])
			dec.XORKeyStream(make([]byte, 64), header)
			reversed := reverse(header[8:56])
			enc := ctr(reversed[:32], reversed[32:])
			reader := &cipher.StreamReader{S: dec, R: remote}
			send := func(frame []byte) bool {
				out := make([]byte, len(frame))
				enc.XORKeyStream(out, frame)
				_, err := writeAll(remote, out)
				return err == nil
			}
			data := make([]byte, len(firstFrame))
			if _, err := io.ReadFull(reader, data); err != nil {
				return
			}
			if !isPrimary {
				pendingAtBackup <- data
				send(firstFrame)
				return
			}
			if send(firstFrame) {
				if _, err := io.ReadFull(reader, data); err == nil && send(quickAck) {
					send(unsolicited)
				}
			}
		}()
		return &tcpPeer{local}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	s.router.pool.close()
	if err := s.Start(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client, err := net.DialTimeout("tcp", s.Snapshot().Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := writeAll(client, append(init, unhex(t, v.ClientCipher)...)); err != nil {
		t.Fatal(err)
	}
	initial := make([]byte, len(firstFrame))
	if _, err := io.ReadFull(client, initial); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256(append(append([]byte(nil), init[8:40]...), secret...))
	enc := ctr(key[:], init[40:56])
	enc.XORKeyStream(make([]byte, len(init)+len(firstFrame)), make([]byte, len(init)+len(firstFrame)))
	pending := append([]byte(nil), firstFrame...)
	pending[len(pending)-1] ^= 2
	out := make([]byte, len(pending))
	enc.XORKeyStream(out, pending)
	if _, err := writeAll(client, out); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, make([]byte, len(quickAck)+len(unsolicited)+len(firstFrame))); err != nil {
		t.Fatalf("quick ACK, update and replay response: %v", err)
	}
	if got := <-pendingAtBackup; !bytes.Equal(got, pending) {
		t.Fatalf("replayed %x, want %x", got, pending)
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("second drop should reconnect, got %v", err)
	}
	snap := s.Snapshot()
	if snap.Switches != 1 || len(snap.Disconnects) < 2 || snap.Disconnects[len(snap.Disconnects)-1].RecoveryFailure != "replay_ambiguous" {
		t.Fatalf("expected one switch then ambiguous replay: %+v", snap.Disconnects)
	}
}

func (p terminalReadPeer) Read([]byte) (int, error) {
	<-p.readFailed
	return 0, io.ErrUnexpectedEOF
}

func TestTerminalReadInterruptsBlockedUpstreamWrite(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	failed := make(chan struct{})
	up := terminalReadPeer{peer: &tcpPeer{local}, readFailed: failed}
	dec := ctr(make([]byte, 32), make([]byte, 16))
	msgs, done, _ := startUpstreamReader(context.Background(), up, nil, dec, 0xef)
	write := make(chan error, 1)
	go func() { write <- up.WritePacket(bytes.NewReader([]byte{1}), 1) }()
	select {
	case <-write:
		t.Fatal("write did not block")
	case <-time.After(20 * time.Millisecond):
	}
	close(failed)
	select {
	case err := <-write:
		if err == nil {
			t.Fatal("interrupted write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("terminal read did not interrupt blocked write")
	}
	if msg := <-msgs; msg.err != io.ErrUnexpectedEOF {
		t.Fatalf("reader failure = %v", msg.err)
	}
	<-done
}

func TestLargeClientFramesShareBudgetWithoutBlockingSmallFrames(t *testing.T) {
	var s Server
	if err := s.frameBudget.acquire(context.Background(), clientFrameBudget); err != nil {
		t.Fatal(err)
	}
	full := make([]byte, 4)
	binary.LittleEndian.PutUint32(full, maxPacket)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if msg := s.readClientFrame(ctx, bytes.NewReader(full), 0xdd, 3, nil); msg.err != context.Canceled {
		t.Fatalf("exhausted budget = %v", msg.err)
	}
	small := []byte{4, 0, 0, 0, 1, 2, 3, 4}
	got := s.readClientFrame(ctx, bytes.NewReader(small), 0xdd, 2, nil)
	defer got.release()
	if got.err != nil || !bytes.Equal(got.frame, small) {
		t.Fatalf("small frame under pressure: %x, %v", got.frame, got.err)
	}
	s.frameBudget.release(clientFrameBudget)
	var deadlines []time.Time
	msg := s.readClientFrame(context.Background(), io.MultiReader(bytes.NewReader(full), bytes.NewReader(make([]byte, maxPacket))), 0xdd, 3, func(deadline time.Time) error {
		deadlines = append(deadlines, deadline)
		return nil
	})
	defer msg.release()
	if msg.err != nil || len(msg.frame) != 4+maxPacket {
		t.Fatalf("maximum legal frame: %d, %v", len(msg.frame), msg.err)
	}
	if len(deadlines) != 2 || deadlines[0].IsZero() || !deadlines[1].IsZero() {
		t.Fatalf("large-frame reservation was not time-limited: %v", deadlines)
	}
}

func TestGuardianPrioritizesDisconnectAndRetainsInUseRetiredRelay(t *testing.T) {
	key, other := poolKey{4, true}, poolKey{2, false}
	s := &Server{usedKeys: map[poolKey]struct{}{key: {}, other: {}}, guardianSignal: make(chan struct{}, 1)}
	s.pingGuardian(key)
	if got := s.usedKeysSnapshot(); len(got) != 2 || got[0] != key {
		t.Fatalf("guardian order: %+v", got)
	}
	r := newRouter(nil, true)
	defer r.pool.close()
	candidate := relayRoute(4, true, "retired.example")
	release := r.retain(candidate)
	r.success(candidate.id, time.Millisecond)
	r.pruneRetiredCommunityRoutes()
	if _, ok := r.known[candidate.id]; !ok {
		t.Fatal("active route pruned")
	}
	release()
	r.pruneRetiredCommunityRoutes()
	if _, ok := r.known[candidate.id]; ok {
		t.Fatal("unused retired route retained")
	}
	if _, ok := r.health[candidate.id]; ok {
		t.Fatal("unused retired health retained")
	}
}
