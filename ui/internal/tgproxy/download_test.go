package tgproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

type downloadPeer struct {
	peer
	src io.Reader
}

func (p downloadPeer) Read(b []byte) (int, error) {
	return p.src.Read(b[:min(4096, len(b))])
}

// Keep framing and buffer ownership under test without network timing.
type copyStream struct{}

func (copyStream) XORKeyStream(dst, src []byte) { copy(dst, src) }

func downloadFixture(size int) []byte {
	data := make([]byte, size+4)
	binary.LittleEndian.PutUint32(data, uint32(size))
	for i := 4; i < len(data); i++ {
		data[i] = byte(i * 37)
	}
	return data
}

func TestDownloadStalledBodyClosesButIdleDoesNot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, partial := range []bool{false, true} {
			remote := newSilentPeer()
			size := 128
			if partial {
				size = 1 << 20
			}
			up := downloadPeer{remote, io.MultiReader(bytes.NewReader(downloadFixture(size)[:8]), remote)}
			msgs, done, _ := startUpstreamReader(t.Context(), up, nil, copyStream{}, 0xee)
			time.Sleep(31 * time.Second)
			if !remote.closed.Load() {
				_ = remote.Close()
				t.Error("incomplete frame blocked indefinitely")
			}
			<-done
			var last upstreamChunkMsg
			for msg := range msgs {
				last = msg
				msg.release()
			}
			if !errors.Is(last.err, context.DeadlineExceeded) || last.midFrame != partial {
				t.Errorf("partial=%v, got %v, %v", partial, last.err, last.midFrame)
			}
		}
		idle := newSilentPeer()
		_, done, _ := startUpstreamReader(t.Context(), idle, nil, copyStream{}, 0xee)
		time.Sleep(time.Minute)
		if idle.closed.Load() {
			t.Error("closed idle channel between messages")
		}
		_ = idle.Close()
		<-done
	})
}

type slowDownload struct{ io.Reader }

func (s slowDownload) Read(b []byte) (int, error) {
	time.Sleep(10 * time.Second)
	return s.Reader.Read(b)
}

func TestDownloadAllowsSlowProgressAndClientBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		remote := newSilentPeer()
		data := downloadFixture(1 << 20)
		up := downloadPeer{remote, slowDownload{bytes.NewReader(data)}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		msgs, done, _ := startUpstreamReader(ctx, up, nil, copyStream{}, 0xee)
		time.Sleep(2 * time.Minute)
		if remote.closed.Load() || len(msgs) != cap(msgs) {
			t.Error("active download interrupted during slow transfer or backpressure")
		}
		cancel()
		<-done
		for msg := range msgs {
			msg.release()
		}
	})
}

func TestFragmentedDownloadIntegrity(t *testing.T) {
	data := append([]byte{1, 2, 3, 0x80}, downloadFixture(2036)...)
	data = append(data, downloadFixture((1<<20)+481)...)
	data = append(data, downloadFixture(48)...)
	up := downloadPeer{newSilentPeer(), bytes.NewReader(data)}
	msgs, done, _ := startUpstreamReader(t.Context(), up, nil, copyStream{}, 0xee)
	var got bytes.Buffer
	for msg := range msgs {
		if msg.err != nil && !errors.Is(msg.err, io.EOF) {
			t.Fatal(msg.err)
		}
		got.Write(msg.data)
		msg.release()
	}
	<-done
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatal("fragmented media, quick ACK or following message corrupted")
	}
}

func BenchmarkFragmentedDownload(b *testing.B) {
	data := downloadFixture(1 << 20)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		up := downloadPeer{newSilentPeer(), bytes.NewReader(data)}
		msgs, done, _ := startUpstreamReader(b.Context(), up, nil, copyStream{}, 0xee)
		n := 0
		for msg := range msgs {
			n += len(msg.data)
			msg.release()
		}
		<-done
		if n != len(data) {
			b.Fatal(n)
		}
	}
}
