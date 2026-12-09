// Package masquetest — местный узел MASQUE для тестов: принимает CONNECT-IP
// поверх HTTP/3 так же, как Cloudflare, и отвечает изнутри туннеля от имени
// 1.1.1.1 (trace на 443, эхо на 7, DNS) и 8.8.8.8 (DNS).
package masquetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fitting-1c/evasion/internal/connectip"
	"github.com/fitting-1c/evasion/internal/warp"
)

var (
	ClientIPv4 = netip.MustParseAddr("172.16.0.2")
	ClientIPv6 = netip.MustParseAddr("fd00::2")
)

// Server — запущенный узел.
type Server struct {
	// Addr — "127.0.0.1:порт" узла.
	Addr string
	// PublicKeyPEM — ключ узла, к которому привязывается клиент.
	PublicKeyPEM string

	dev tun.Device
	h3  *http3.Server
	udp net.PacketConn

	mu         sync.Mutex
	cur        *connectip.Conn
	sessions   int
	status     int
	serverName string
	clientKey  *ecdsa.PublicKey
}

// Start поднимает узел; он закрывается в t.Cleanup.
func Start(t testing.TB) *Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"),
	}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Addr:         udp.LocalAddr().String(),
		PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
		dev:          dev,
		udp:          udp,
	}
	template := uritemplate.MustNew(warp.MasqueConnectURI)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		req, err := connectip.ParseRequest(r, template, "cf-connect-ip")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		status := s.status
		s.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		conn, err := (&connectip.Proxy{}).Proxy(w, req)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.cur = conn
		s.sessions++
		s.mu.Unlock()
		buf := make([]byte, 65535)
		for {
			n, err := conn.ReadPacket(buf, true)
			if err != nil {
				return
			}
			_, _ = dev.Write([][]byte{buf[:n]}, 0)
		}
	})
	s.h3 = &http3.Server{
		Handler:         mux,
		EnableDatagrams: true,
		// Как у Cloudflare: пакет туннеля MTU 1280 помещается в датаграмму
		// сразу, а не после поиска MTU пути. Иначе эхо иногда стояло 10 с.
		QUICConfig: &quic.Config{EnableDatagrams: true, InitialPacketSize: 1350},
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			NextProtos:   []string{http3.NextProtoH3},
			ClientAuth:   tls.RequireAnyClientCert,
			VerifyConnection: func(cs tls.ConnectionState) error {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.serverName = cs.ServerName
				if len(cs.PeerCertificates) > 0 {
					s.clientKey, _ = cs.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey)
				}
				return nil
			},
		},
	}
	go func() { _ = s.h3.Serve(udp) }()
	go s.fromStack()
	serveServices(stack)
	t.Cleanup(s.Close)
	return s
}

func (s *Server) fromStack() {
	bufs := [][]byte{make([]byte, 65535)}
	sizes := []int{0}
	for {
		if _, err := s.dev.Read(bufs, sizes, 0); err != nil {
			return
		}
		s.mu.Lock()
		conn := s.cur
		s.mu.Unlock()
		if conn != nil {
			_, _ = conn.WritePacket(bufs[0][:sizes[0]])
		}
	}
}

// Close останавливает узел.
func (s *Server) Close() {
	_ = s.h3.Close()
	_ = s.udp.Close()
	_ = s.dev.Close()
}

// DropSession обрывает текущее подключение клиента.
func (s *Server) DropSession() {
	s.mu.Lock()
	conn := s.cur
	s.cur = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// SetStatus — ответ на следующие CONNECT-IP вместо 200 (0 — снова принимать).
func (s *Server) SetStatus(code int) {
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

// Sessions — сколько подключений CONNECT-IP принято.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// ServerName — SNI последнего клиента.
func (s *Server) ServerName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverName
}

// ClientKey — ключ из сертификата последнего клиента.
func (s *Server) ClientKey() *ecdsa.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clientKey
}

// Account — устройство MASQUE, привязанное к этому узлу.
func (s *Server) Account(t testing.TB) *warp.MasqueAccount {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &warp.MasqueAccount{
		DeviceID:          "dev-masque",
		Token:             "tok-masque",
		PrivateKey:        base64.StdEncoding.EncodeToString(der),
		EndpointPublicKey: s.PublicKeyPEM,
		EndpointV4:        "127.0.0.1",
		IPv4:              ClientIPv4,
		IPv6:              ClientIPv6,
	}
}

// WaitSessions ждёт, пока узел примет n подключений.
func (s *Server) WaitSessions(ctx context.Context, n int) bool {
	for s.Sessions() < n {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
	return true
}
