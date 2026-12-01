package albion

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Вердикты по региону.
const (
	VerdictOpen       = "open"        // вход отвечает, пакеты не теряются
	VerdictThrottled  = "throttled"   // вход отвечает, дальше пакеты пропадают
	VerdictUDPBlocked = "udp_blocked" // UDP молчит, по TCP тот же адрес отвечает
	VerdictBlocked    = "blocked"     // молчат и UDP, и TCP, при этом другой регион отвечает
	VerdictUnknown    = "unknown"     // не ответил ни один регион: сравнивать не с чем
)

// Options задаёт пределы проверки; нулевые поля берут значения по умолчанию.
type Options struct {
	Timeout  time.Duration // ожидание одного ответа
	Attempts int           // попыток первого пакета
	Pings    int           // пингов после рукопожатия
	Interval time.Duration // пауза между пингами
	UDPPort  int
	TCPPort  int
	Resolve  func(ctx context.Context, host string) ([]string, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	if o.Attempts <= 0 {
		o.Attempts = 3
	}
	if o.Pings <= 0 {
		o.Pings = 8
	}
	if o.Interval <= 0 {
		o.Interval = 200 * time.Millisecond
	}
	if o.UDPPort == 0 {
		o.UDPPort = LoginPort
	}
	if o.TCPPort == 0 {
		o.TCPPort = FallbackTCPPort
	}
	if o.Resolve == nil {
		o.Resolve = func(ctx context.Context, host string) ([]string, error) {
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				out = append(out, ip.String())
			}
			return out, err
		}
	}
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	return o
}

type UDPResult struct {
	Handshake  bool   `json:"handshake"`
	RTTMillis  int64  `json:"rttMs"`
	PingsSent  int    `json:"pingsSent"`
	PingsAcked int    `json:"pingsAcked"`
	Error      string `json:"error,omitempty"`
}

type TCPResult struct {
	Open bool `json:"open"`
	// Refused: порт закрыт, но адрес ответил отказом, то есть пакеты до него доходят.
	Refused   bool   `json:"refused"`
	RTTMillis int64  `json:"rttMs"`
	Error     string `json:"error,omitempty"`
}

// Result — что показала проверка одного региона.
type Result struct {
	Region Region `json:"region"`
	Addr   string `json:"addr"`
	// DNSFailed: имя не разрешилось, проверен запасной адрес.
	DNSFailed bool `json:"dnsFailed"`
	// DNSChanged: DNS вернул адрес, которого нет среди известных.
	DNSChanged bool      `json:"dnsChanged"`
	UDP        UDPResult `json:"udp"`
	TCP        TCPResult `json:"tcp"`
	Verdict    string    `json:"verdict"`
	Advice     string    `json:"advice"`
}

// Check проверяет все регионы параллельно и выставляет вердикты.
func Check(ctx context.Context, regions []Region, o Options) []Result {
	o = o.withDefaults()
	out := make([]Result, len(regions))
	var wg sync.WaitGroup
	for i, r := range regions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = probeRegion(ctx, r, o)
		}()
	}
	wg.Wait()
	Classify(out)
	return out
}

func probeRegion(ctx context.Context, r Region, o Options) Result {
	res := Result{Region: r, Addr: r.KnownIP}
	rctx, cancel := context.WithTimeout(ctx, o.Timeout)
	ips, err := o.Resolve(rctx, r.LoginHost)
	cancel()
	if err != nil || len(ips) == 0 {
		res.DNSFailed = true
	} else {
		res.Addr = ips[0]
		res.DNSChanged = true
		for _, ip := range ips {
			if ip == r.KnownIP {
				res.Addr, res.DNSChanged = ip, false
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		res.UDP = probeUDP(ctx, net.JoinHostPort(res.Addr, strconv.Itoa(o.UDPPort)), o)
	}()
	go func() {
		defer wg.Done()
		res.TCP = probeTCP(ctx, net.JoinHostPort(res.Addr, strconv.Itoa(o.TCPPort)), o)
	}()
	wg.Wait()
	return res
}

func probeTCP(ctx context.Context, addr string, o Options) TCPResult {
	dctx, cancel := context.WithTimeout(ctx, 2*o.Timeout)
	defer cancel()
	start := time.Now()
	c, err := o.Dial(dctx, "tcp4", addr)
	if err != nil {
		return TCPResult{Refused: refused(err), Error: shortError(err)}
	}
	_ = c.Close()
	return TCPResult{Open: true, RTTMillis: time.Since(start).Milliseconds()}
}

// probeUDP проходит рукопожатие Photon и считает, сколько пингов подтверждено.
func probeUDP(ctx context.Context, addr string, o Options) UDPResult {
	c, err := o.Dial(ctx, "udp4", addr)
	if err != nil {
		return UDPResult{Error: shortError(err)}
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()

	var seed [4]byte
	_, _ = rand.Read(seed[:])
	challenge := binary.BigEndian.Uint32(seed[:])
	began := time.Now()
	clock := func() uint32 { return uint32(time.Since(began).Milliseconds()) }
	buf := make([]byte, 1500)
	// await читает ответы до срока, пока match не примет один из них.
	await := func(match func(datagram) bool) bool {
		_ = c.SetReadDeadline(time.Now().Add(o.Timeout))
		for ctx.Err() == nil {
			n, err := c.Read(buf)
			if err != nil {
				return false
			}
			d, err := parseDatagram(buf[:n])
			if err == nil && d.challenge == challenge && match(d) {
				return true
			}
		}
		return false
	}

	var res UDPResult
	var peer uint16
	for range o.Attempts {
		sent := time.Now()
		if _, err = c.Write(connectPacket(clock(), challenge)); err != nil {
			return UDPResult{Error: shortError(err)}
		}
		ok := await(func(d datagram) bool {
			for _, cmd := range d.commands {
				if cmd.kind == cmdVerifyConnect && len(cmd.payload) >= 2 {
					peer = binary.BigEndian.Uint16(cmd.payload)
					_, _ = c.Write(ackPacket(peer, clock(), challenge, cmd.seq, d.sentTime))
					return true
				}
			}
			return false
		})
		if ok {
			res.Handshake, res.RTTMillis = true, time.Since(sent).Milliseconds()
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	if !res.Handshake {
		res.Error = "нет ответа"
		return res
	}
	for i := range o.Pings {
		seq := uint32(2 + i)
		if _, err = c.Write(pingPacket(peer, clock(), challenge, seq)); err != nil {
			break
		}
		res.PingsSent++
		if await(func(d datagram) bool { return d.acks(seq) }) {
			res.PingsAcked++
		}
		select {
		case <-ctx.Done():
			return res
		case <-time.After(o.Interval):
		}
	}
	_, _ = c.Write(disconnectPacket(peer, clock(), challenge))
	return res
}

// refused: на Windows отказ приходит кодом WSAECONNREFUSED (10061).
func refused(err error) bool {
	var errno syscall.Errno
	return errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &errno) && errno == 10061
}

func shortError(err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return "нет ответа"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

// Classify выставляет вердикты, сравнивая регионы между собой: молчание
// региона значит блокировку, только если другой регион из той же сети отвечает.
func Classify(results []Result) {
	reachable := false
	for _, r := range results {
		reachable = reachable || r.UDP.Handshake || r.TCP.Open || r.TCP.Refused
	}
	for i := range results {
		r := &results[i]
		switch {
		case r.UDP.Handshake && r.UDP.PingsAcked*4 >= r.UDP.PingsSent*3:
			r.Verdict, r.Advice = VerdictOpen, "регион доступен напрямую"
		case r.UDP.Handshake:
			r.Verdict, r.Advice = VerdictThrottled, "вход проходит, дальше пакеты теряются: нужен UDP-десинк"
		case r.TCP.Open || r.TCP.Refused:
			r.Verdict, r.Advice = VerdictUDPBlocked, "адрес доступен, режется UDP: нужен UDP-десинк"
		case reachable:
			r.Verdict, r.Advice = VerdictBlocked, "адрес не отвечает ни по UDP, ни по TCP: нужен маршрут через туннель"
		default:
			r.Verdict, r.Advice = VerdictUnknown, "не ответил ни один регион: проверьте интернет, файрвол и антивирус"
		}
	}
}
