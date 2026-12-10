package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/connectip"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fitting-1c/evasion/internal/warp"
)

// Туннель WARP поверх MASQUE (CONNECT-IP, RFC 9484, внутри HTTP/3). Те же
// netstack и методы, что у WireGuard-туннеля: DialContext, ListenUDP,
// ProbeUDP. Меняется только то, чем пакеты уходят к Cloudflare. Связь
// переподнимается сама, пока туннель не закрыт.

const (
	masqueDialTimeout = 10 * time.Second
	masqueKeepalive   = 30 * time.Second
	// masqueInitialPacket — размер пакета QUIC с самого начала: в 1280 байт
	// внутренний пакет MTU 1280 не помещается, и TLS к сайтам виснет до того,
	// как поиск MTU пути поднимет размер. 1350 проходит и через PPPoE.
	masqueInitialPacket  = 1350
	masqueRedialMin      = 500 * time.Millisecond
	masqueRedialMax      = 30 * time.Second
	masqueRequestProto   = "cf-connect-ip"
	masqueSettingsDgram0 = 0x276 // SETTINGS_H3_DATAGRAM_00: его шлёт официальный клиент
)

// MasqueOptions — настройки туннеля MASQUE.
type MasqueOptions struct {
	Account *warp.MasqueAccount
	// Endpoint — "IP:порт" узла; пусто — EndpointV4 из записи и порт 443.
	Endpoint string
	MTU      int
	DNS      []netip.Addr
	Logger   *slog.Logger
	// DialTimeout — ожидание подключения; 0 — 10 с.
	DialTimeout time.Duration
}

// OpenMasque поднимает туннель MASQUE. В отличие от WireGuard подключение
// проверяется сразу: ошибка значит, что узел не ответил или отверг ключ.
func OpenMasque(ctx context.Context, opts MasqueOptions) (*Tunnel, error) {
	if opts.Account == nil {
		return nil, fmt.Errorf("tunnel: masque: не задано устройство")
	}
	if err := opts.Account.Validate(); err != nil {
		return nil, err
	}
	key, peer, err := opts.Account.Keys()
	if err != nil {
		return nil, err
	}
	endpoint := opts.Endpoint
	if endpoint == "" {
		endpoint = net.JoinHostPort(opts.Account.EndpointV4, strconv.Itoa(warp.MasquePort))
	}
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("tunnel: masque: адрес узла %q: %w", endpoint, err)
	}
	mtu := opts.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	dns := opts.DNS
	if dns == nil {
		dns = DefaultDNS
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = masqueDialTimeout
	}
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{opts.Account.IPv4, opts.Account.IPv6}, dns, mtu)
	if err != nil {
		return nil, fmt.Errorf("tunnel: netstack: %w", err)
	}
	udpAddr := net.UDPAddrFromAddrPort(addr)
	dial := func(ctx context.Context) (*masqueSession, error) {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return dialMasque(dctx, udpAddr, key, peer)
	}
	first, err := dial(ctx)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	link := newMasqueLink(dev, dial, first, logger)
	return opened(&Tunnel{
		stack:    stack,
		logger:   logger,
		endpoint: endpoint,
		ipv4:     opts.Account.IPv4,
		ipv6:     opts.Account.IPv6,
		masque:   link,
	}), nil
}

// masqueSession — одно подключение QUIC с потоком CONNECT-IP.
type masqueSession struct {
	udp  net.PacketConn
	qtr  *quic.Transport
	h3   *http3.Transport
	qc   *quic.Conn
	ip   *connectip.Conn
	once sync.Once
}

func (s *masqueSession) close() {
	s.once.Do(func() {
		if s.ip != nil {
			_ = s.ip.Close()
		}
		if s.h3 != nil {
			_ = s.h3.Close()
		}
		if s.qc != nil {
			_ = s.qc.CloseWithError(0, "")
		}
		if s.qtr != nil {
			_ = s.qtr.Close()
		}
		_ = s.udp.Close()
	})
}

// masqueTLS — TLS для узла MASQUE: свой самоподписанный сертификат на ключе
// устройства (по нему Cloudflare узнаёт устройство) и привязка к ключу узла
// вместо проверки цепочки: SNI у узла чужой.
func masqueTLS(key *ecdsa.PrivateKey, peer *ecdsa.PublicKey) (*tls.Config, error) {
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tunnel: masque: сертификат: %w", err)
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ServerName:         warp.MasqueSNI,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeer(raw, peer)
		},
	}, nil
}

func verifyMasquePeer(raw [][]byte, peer *ecdsa.PublicKey) error {
	if len(raw) == 0 {
		return errors.New("tunnel: masque: узел не прислал сертификат")
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return err
	}
	got, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !got.Equal(peer) {
		return errors.New("tunnel: masque: ключ узла не совпал с ключом из регистрации")
	}
	return nil
}

func dialMasque(ctx context.Context, endpoint *net.UDPAddr, key *ecdsa.PrivateKey, peer *ecdsa.PublicKey) (*masqueSession, error) {
	tlsConf, err := masqueTLS(key, peer)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if endpoint.IP.To4() == nil {
		network = "udp6"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("tunnel: masque: сокет: %w", err)
	}
	s := &masqueSession{udp: udp}
	// Без ConnectionIDLength узел Cloudflare иногда рвёт связь с PROTOCOL_VIOLATION.
	s.qtr = &quic.Transport{Conn: udp, ConnectionIDLength: 20}
	s.qc, err = s.qtr.Dial(ctx, endpoint, tlsConf, &quic.Config{
		EnableDatagrams:   true,
		KeepAlivePeriod:   masqueKeepalive,
		InitialPacketSize: masqueInitialPacket,
	})
	if err != nil {
		s.close()
		return nil, fmt.Errorf("tunnel: masque: QUIC: %w", err)
	}
	s.h3 = &http3.Transport{
		EnableDatagrams:    true,
		AdditionalSettings: map[uint64]uint64{masqueSettingsDgram0: 1},
		DisableCompression: true,
	}
	template := uritemplate.MustNew(warp.MasqueConnectURI)
	ipc, rsp, err := connectip.Dial(ctx, s.h3.NewClientConn(s.qc), template, masqueRequestProto, http.Header{"User-Agent": []string{""}}, true)
	if err != nil {
		s.close()
		return nil, fmt.Errorf("tunnel: masque: CONNECT-IP: %w", err)
	}
	s.ip = ipc
	if rsp.StatusCode != http.StatusOK {
		s.close()
		return nil, fmt.Errorf("tunnel: masque: узел ответил %s", rsp.Status)
	}
	return s, nil
}

// masqueLink гоняет пакеты между netstack и текущим подключением и
// переподключается, когда подключение падает.
type masqueLink struct {
	dev    tun.Device
	dial   func(context.Context) (*masqueSession, error)
	logger *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	wg     sync.WaitGroup

	mu   sync.Mutex
	cur  *masqueSession
	once sync.Once
}

func newMasqueLink(dev tun.Device, dial func(context.Context) (*masqueSession, error), first *masqueSession, logger *slog.Logger) *masqueLink {
	ctx, cancel := context.WithCancel(context.Background())
	l := &masqueLink{dev: dev, dial: dial, logger: logger, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), cur: first}
	l.wg.Add(3)
	go l.fromStack()
	go l.toStack(first)
	go l.supervise()
	return l
}

func (l *masqueLink) current() *masqueSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cur
}

func (l *masqueLink) connected() bool { return l.current() != nil }

// lost снимает упавшее подключение и будит переподключение.
func (l *masqueLink) lost(s *masqueSession, err error) {
	l.mu.Lock()
	if l.cur != s {
		l.mu.Unlock()
		return
	}
	l.cur = nil
	l.mu.Unlock()
	s.close()
	if l.ctx.Err() == nil {
		l.logger.Info("tunnel: masque: связь потеряна, переподключаюсь", "err", err)
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// fromStack — пакеты из netstack к Cloudflare. Пока связи нет, пакеты
// отбрасываются: TCP повторит сам, UDP-приложения переживут потерю.
func (l *masqueLink) fromStack() {
	defer l.wg.Done()
	bufs := [][]byte{make([]byte, 65535)}
	sizes := []int{0}
	for {
		if _, err := l.dev.Read(bufs, sizes, 0); err != nil {
			return
		}
		s := l.current()
		if s == nil {
			continue
		}
		icmp, err := s.ip.WritePacket(bufs[0][:sizes[0]])
		if err != nil {
			if errors.As(err, new(*connectip.CloseError)) {
				l.lost(s, err)
			}
			continue
		}
		if len(icmp) > 0 {
			_, _ = l.dev.Write([][]byte{icmp}, 0)
		}
	}
}

// toStack — пакеты от Cloudflare в netstack, пока живо подключение s.
func (l *masqueLink) toStack(s *masqueSession) {
	defer l.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := s.ip.ReadPacket(buf, true)
		if err != nil {
			if errors.As(err, new(*connectip.CloseError)) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || l.ctx.Err() != nil {
				l.lost(s, err)
				return
			}
			continue
		}
		if _, err := l.dev.Write([][]byte{buf[:n]}, 0); err != nil {
			l.lost(s, err)
			return
		}
	}
}

func (l *masqueLink) supervise() {
	defer l.wg.Done()
	delay := masqueRedialMin
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-l.wake:
		}
		for l.current() == nil {
			s, err := l.dial(l.ctx)
			if err == nil {
				l.mu.Lock()
				if l.ctx.Err() != nil {
					l.mu.Unlock()
					s.close()
					return
				}
				l.cur = s
				l.mu.Unlock()
				l.wg.Add(1)
				go l.toStack(s)
				l.logger.Info("tunnel: masque: связь восстановлена")
				delay = masqueRedialMin
				break
			}
			select {
			case <-l.ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(delay*2, masqueRedialMax)
		}
	}
}

func (l *masqueLink) close() {
	l.once.Do(l.shutdown)
}

func (l *masqueLink) shutdown() {
	l.cancel()
	l.mu.Lock()
	s := l.cur
	l.cur = nil
	l.mu.Unlock()
	if s != nil {
		s.close()
	}
	_ = l.dev.Close()
	l.wg.Wait()
}
