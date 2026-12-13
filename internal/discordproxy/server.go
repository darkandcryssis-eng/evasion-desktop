package discordproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type DialContextFunc func(context.Context, string, string) (net.Conn, error)

const connectIOTimeout = 10 * time.Second

type Server struct {
	Dial DialContextFunc
	// Passthrough, если задан, обслуживает адреса вне Discord (порт 443)
	// вместо отказа. Нужен, когда клиент Discord целиком заведён на прокси:
	// сторонние узлы (капча, вложения, встраиваемые плееры) идут обычным
	// маршрутом, а не обрываются.
	Passthrough DialContextFunc
	// ExtraPassthrough, если задан и вернул true, пускает в Passthrough
	// точный адрес и на другом порту (например, DoT :853 резерва DNS).
	ExtraPassthrough func(address string) bool
	// Reroute, если задан и вернул true, ведёт узел Discord через Passthrough:
	// так вызывающий переводит узел на другой маршрут, когда прямой не работает.
	Reroute func(host string) bool
	// NoReply, если больше нуля, обрывает соединение, на которое клиент уже
	// отправил данные, а узел за это время не ответил ни байтом. Клиент
	// подключается заново сразу, а не через свой долгий тайм-аут, и движок
	// успевает сменить стратегию.
	NoReply time.Duration
	// DirectNoReply retries silent IPv4 connections on Dial, not Passthrough.
	DirectNoReply time.Duration
	// OnStall вызывается для каждого соединения, оборванного по NoReply.
	OnStall func(host string)
	// SplitHello, если задан и вернул true для узла Discord, отправляет его
	// ClientHello двумя записями TLS с границей внутри имени узла.
	SplitHello func(host string) bool
	// SkipHooks disables SplitHello and NoReply monitoring for an upstream connection.
	SkipHooks func(net.Conn) bool
	// PAC, если задан, отдаётся по GET /proxy.pac: сценарий автонастройки
	// прокси, по которому браузер приводит сюда выбранные сайты.
	PAC    func() string
	Logger *slog.Logger
	// StatsFile, если задан, — куда при изменениях (не чаще раза в 10 с)
	// пишется сводка соединений клиента по узлам: её берёт отчёт об ошибке.
	StatsFile string
	wg        sync.WaitGroup

	connMu sync.Mutex
	conns  map[net.Conn]activeConn

	statsMu sync.Mutex
	stats   map[string]*hostStats
	dirty   bool
}

// hostStats — что реально происходило с соединениями клиента к одному узлу.
type hostStats struct {
	opened, active, silent int
	unreplied              int
	replied                atomic.Int64
	up, down               atomic.Int64
	lastDown               atomic.Int64 // UnixNano последнего входящего блока
	remote                 string       // адрес последнего соединения с узлом
	idleDrops              []time.Time  // обрывы «тихих» соединений за последнее время
}

type hostReport struct {
	Host        string `json:"host"`
	Connections int    `json:"connections"`
	Replied     int64  `json:"replied"`
	Unreplied   int    `json:"unreplied"`
}

func (s *Server) reportStats() []hostReport {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	var out []hostReport
	for _, host := range []string{"discord.com", "gateway.discord.gg"} {
		if st := s.stats[host]; st != nil && st.opened != 0 {
			out = append(out, hostReport{host, st.opened, st.replied.Load(), st.unreplied})
		}
	}
	return out
}

func (s *Server) track(host string, fn func(*hostStats)) *hostStats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if s.stats == nil {
		s.stats = make(map[string]*hostStats)
	}
	st := s.stats[host]
	if st == nil {
		if len(s.stats) >= 256 {
			return &hostStats{}
		}
		st = &hostStats{}
		s.stats[host] = st
	}
	fn(st)
	s.dirty = true
	return st
}

// Summary возвращает сводку по узлам и сбрасывает признак изменений.
// Пустая строка — с прошлого вызова ничего не менялось.
func (s *Server) Summary() string {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	active := false
	for _, st := range s.stats {
		active = active || st.active > 0
	}
	if !s.dirty && !active {
		return ""
	}
	s.dirty = false
	now := time.Now()
	hosts := make([]string, 0, len(s.stats))
	for host := range s.stats {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	var b strings.Builder
	for _, host := range hosts {
		st := s.stats[host]
		fmt.Fprintf(&b, "%s: соединений %d, открыто %d, без ответа %d, отправлено %d Б, получено %d Б",
			host, st.opened, st.active, st.silent, st.up.Load(), st.down.Load())
		if last := st.lastDown.Load(); last != 0 && st.active > 0 {
			fmt.Fprintf(&b, ", тишина %d с", int(now.Sub(time.Unix(0, last)).Seconds()))
			if st.remote != "" {
				fmt.Fprintf(&b, ", адрес %s", st.remote)
			}
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// HostStats — соединения клиента к одному узлу, как их видел прокси.
type HostStats struct {
	Host        string `json:"host"`
	Connections int    `json:"connections"`
	Active      int    `json:"active"`
	Replied     int64  `json:"replied"`
	Unreplied   int    `json:"unreplied"`
	Silent      int    `json:"silent"`
	Up          int64  `json:"up"`
	Down        int64  `json:"down"`
}

// StatsSnapshot — содержимое StatsFile.
type StatsSnapshot struct {
	At    time.Time   `json:"at"`
	Hosts []HostStats `json:"hosts"`
}

func (s *Server) writeStats() {
	if s.StatsFile == "" {
		return
	}
	s.statsMu.Lock()
	snap := StatsSnapshot{At: time.Now(), Hosts: make([]HostStats, 0, len(s.stats))}
	for host, st := range s.stats {
		snap.Hosts = append(snap.Hosts, HostStats{host, st.opened, st.active, st.replied.Load(), st.unreplied, st.silent, st.up.Load(), st.down.Load()})
	}
	s.statsMu.Unlock()
	sort.Slice(snap.Hosts, func(i, j int) bool { return snap.Hosts[i].Host < snap.Hosts[j].Host })
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.StatsFile), 0o755)
	tmp := s.StatsFile + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, s.StatsFile)
	}
}

func (s *Server) reportLoop(ctx context.Context) {

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			summary := s.Summary()
			if summary == "" {
				continue
			}
			s.writeStats()
			if s.Logger != nil {
				s.Logger.Info("прокси Discord: соединения клиента", "узлы", summary)
				if stats := s.reportStats(); len(stats) != 0 {
					s.Logger.Info("discord_proxy_diagnostics", "hosts", stats)
				}
			}
		}
	}
}

type activeConn struct {
	host     string
	upstream net.Conn
}

func (s *Server) register(host string, client, upstream net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]activeConn)
	}
	s.conns[client] = activeConn{host: host, upstream: upstream}
}

func (s *Server) unregister(client net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	delete(s.conns, client)
}

// Drop обрывает открытые соединения к узлам, для которых match вернул true, и
// возвращает их число. Клиент при этом сам подключается заново.
func (s *Server) Drop(match func(host string) bool) int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	dropped := 0
	for client, conn := range s.conns {
		if match(conn.host) {
			_ = client.Close()
			_ = conn.upstream.Close()
			dropped++
		}
	}
	return dropped
}

type countingWriter struct {
	w     io.Writer
	n     *atomic.Int64 // по соединению
	total *atomic.Int64 // по узлу
	stamp *atomic.Int64
	first *atomic.Int64
}

// Write засчитывает байты до записи: получатель может ответить раньше, чем
// запись вернёт управление, и ответ не должен опередить счёт.
func (c countingWriter) Write(p []byte) (int, error) {
	count := c.n.Add(int64(len(p)))
	c.total.Add(int64(len(p)))
	n, err := c.w.Write(p)
	if short := int64(len(p) - n); short > 0 {
		c.n.Add(-short)
		c.total.Add(-short)
	}
	if c.stamp != nil && n > 0 {
		c.stamp.Store(time.Now().UnixNano())
	}
	if c.first != nil && n > 0 && count == int64(len(p)) {
		c.first.Add(1)
	}
	return n, err
}

func AllowedHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, domain := range []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.co", "discordstatus.com"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func allowedTarget(address string) (string, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || !AllowedHost(host) {
		return "", fmt.Errorf("адрес не относится к Discord")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", fmt.Errorf("некорректный порт")
	}
	switch port {
	case 443, 2053, 2083, 2087, 2096, 8443:
	default:
		return "", fmt.Errorf("порт запрещён")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	listenerDone := make(chan struct{})
	go func() {
		defer close(listenerDone)
		<-ctx.Done()
		_ = ln.Close()
	}()
	reportDone := make(chan struct{})
	go func() {
		defer close(reportDone)
		s.reportLoop(ctx)
	}()
	defer func() {
		cancel()
		<-listenerDone
		s.wg.Wait()
		<-reportDone
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(connectIOTimeout))
	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClient()

	reader := bufio.NewReader(client)
	req, err := http.ReadRequest(reader)
	if err != nil {
		writeError(client, http.StatusBadRequest)
		return
	}
	if req.Method == http.MethodGet && req.URL.Path == "/proxy.pac" && s.PAC != nil {
		body := s.PAC()
		_, _ = fmt.Fprintf(client, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	if req.Method != http.MethodConnect {
		writeError(client, http.StatusMethodNotAllowed)
		return
	}
	dial := s.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	own := true
	rerouted := false
	target, err := allowedTarget(req.Host)
	if err != nil {
		own = false
		target, err = passthroughTarget(req.Host)
		if err != nil && s.ExtraPassthrough != nil && s.ExtraPassthrough(req.Host) {
			target, err = req.Host, nil
		}
		if err != nil || s.Passthrough == nil {
			s.warn("прокси Discord: адрес отклонён", "адрес", req.Host)
			writeError(client, http.StatusForbidden)
			return
		}
		dial = s.Passthrough
	} else if host, _, _ := net.SplitHostPort(target); s.Reroute != nil && s.Passthrough != nil && s.Reroute(host) {
		dial = s.Passthrough
		rerouted = true
	}
	upstream, err := dial(ctx, "tcp", target)
	_ = client.SetWriteDeadline(time.Now().Add(connectIOTimeout))
	if err != nil {
		s.warn("прокси Discord: соединение не установлено", "адрес", target, "err", err)
		writeError(client, http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	host, _, _ := net.SplitHostPort(target)
	s.register(host, client, upstream)
	defer s.unregister(client)
	var up, down atomic.Int64
	remote := ""
	if addr, ok := upstream.RemoteAddr().(*net.TCPAddr); ok {
		remote = addr.IP.String()
	}
	stats := s.track(host, func(st *hostStats) { st.opened++; st.active++; st.remote = remote })
	defer func() {
		s.track(host, func(st *hostStats) {
			st.active--
			if down.Load() == 0 {
				st.unreplied++
				if up.Load() > 0 {
					st.silent++
				}
			}
		})
	}()

	var lastUp, connDown, discard atomic.Int64
	var pending atomic.Int64 // сколько клиент отправил после последнего байта от узла
	var answers atomic.Int64 // сколько раз узел ответил на отправленное клиентом
	var finished atomic.Bool // клиент отправил первую запись с данными приложения
	var flight atomic.Int64  // сколько узел прислал к моменту, когда клиент завершил рукопожатие
	var asked atomic.Int64   // сколько клиент отправил к концу своего рукопожатия
	var partial atomic.Bool  // ответ узла остановился посреди записи TLS
	records := &tlsRecords{done: &finished, down: &down, flight: &flight, up: &up, asked: &asked}
	skipHooks := s.SkipHooks != nil && s.SkipHooks(upstream)
	timeout := s.NoReply
	silentOnly := false
	if timeout == 0 && s.DirectNoReply > 0 && own && !rerouted {
		if addr, ok := upstream.RemoteAddr().(*net.TCPAddr); ok && addr.IP.To4() != nil {
			timeout, silentOnly = s.DirectNoReply, true
		}
	}
	if timeout > 0 && !skipHooks {
		drop := func() {
			if s.OnStall != nil {
				s.OnStall(host)
			}
			_ = upstream.Close()
			_ = client.Close()
		}
		watchCtx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		go s.watch(watchCtx, host, timeout, silentOnly, &up, &down, &lastUp, &connDown, &flight, &pending, &asked, &answers, &finished, drop)

		if !silentOnly {
			cutCtx, stopCut := context.WithCancel(ctx)
			defer stopCut()
			go s.watchCut(cutCtx, host, &up, &down, &connDown, &partial, drop)
		}
	}

	done := make(chan struct{})
	go func() {
		toUpstream := clientReply{countingWriter{w: upstream, n: &up, total: &stats.up, stamp: &lastUp}, records, &pending}
		var err error
		if own && !skipHooks && s.SplitHello != nil && s.SplitHello(host) {
			var hello []byte
			if hello, err = splitHello(reader, host); err == nil && hello != nil {
				_, err = toUpstream.Write(hello)
			}
		}
		if err == nil {
			_, _ = io.Copy(toUpstream, reader)
		}
		_ = upstream.Close()
		_ = client.Close()
		close(done)
	}()
	replies := countingWriter{w: client, n: &down, total: &stats.down, stamp: &stats.lastDown, first: &stats.replied}
	_, _ = io.Copy(serverReply{countingWriter{w: replies, n: &discard, total: &discard, stamp: &connDown}, &pending, &answers, &recordCut{partial: &partial}}, upstream)
	_ = upstream.Close()
	_ = client.Close()
	<-done
}

// tlsRecords следит за границами записей TLS в потоке клиента и отмечает
// первую запись с данными приложения (тип 23). В TLS 1.3 ею уходит уже
// зашифрованное завершение рукопожатия, в TLS 1.2 — первый запрос: в обоих
// случаях рукопожатие со стороны клиента пройдено.
type tlsRecords struct {
	done   *atomic.Bool
	down   *atomic.Int64
	flight *atomic.Int64
	up     *atomic.Int64
	asked  *atomic.Int64
	header [5]byte
	have   int
	skip   int
	broken bool
}

func (t *tlsRecords) feed(p []byte) {
	for len(p) > 0 && !t.broken && !t.done.Load() {
		if t.skip > 0 {
			n := min(t.skip, len(p))
			t.skip -= n
			p = p[n:]
			continue
		}
		n := copy(t.header[t.have:], p)
		t.have += n
		p = p[n:]
		if t.have < len(t.header) {
			return
		}
		t.have = 0
		switch t.header[0] {
		case 23:
			t.flight.Store(t.down.Load())
			if t.up != nil && t.asked != nil {
				t.asked.Store(t.up.Load())
			}
			t.done.Store(true)
		case 20, 21, 22:
			t.skip = int(t.header[3])<<8 | int(t.header[4])
		default:
			// Не TLS: судить о рукопожатии не по чему, наблюдение снимается.
			t.broken = true
		}
	}
}

type clientReply struct {
	countingWriter
	records *tlsRecords
	pending *atomic.Int64
}

func (c clientReply) Write(p []byte) (int, error) {
	c.records.feed(p)
	c.pending.Add(int64(len(p)))
	return c.countingWriter.Write(p)
}

type serverReply struct {
	countingWriter
	pending *atomic.Int64
	answers *atomic.Int64
	cut     *recordCut
}

func (r serverReply) Write(p []byte) (int, error) {
	if r.pending.Swap(0) > 0 {
		r.answers.Add(1)
	}
	r.cut.feed(p)
	return r.countingWriter.Write(p)
}

// recordCut следит за границами записей TLS в ответе узла и помечает поток,
// остановившийся посреди записи.
type recordCut struct {
	partial *atomic.Bool
	header  [5]byte
	have    int
	skip    int
	broken  bool
}

func (c *recordCut) feed(p []byte) {
	for len(p) > 0 && !c.broken {
		if c.skip > 0 {
			n := min(c.skip, len(p))
			c.skip -= n
			p = p[n:]
			continue
		}
		n := copy(c.header[c.have:], p)
		c.have += n
		p = p[n:]
		if c.have < len(c.header) {
			break
		}
		c.have = 0
		if c.header[0] < 20 || c.header[0] > 23 {
			// Не TLS: границ записей нет, наблюдение снимается.
			c.broken = true
			break
		}
		c.skip = int(c.header[3])<<8 | int(c.header[4])
	}
	c.partial.Store(!c.broken && (c.skip > 0 || c.have > 0))
}

// watchCut обрывает соединение, в котором ответ узла остановился посреди
// записи TLS. Узел отправляет запись целиком, и её хвост приходит следом за
// началом; тишина посреди записи — поток, замороженный по дороге. Клиент сам
// ждал бы его до своего тайм-аута, а после обрыва сразу повторяет. В отличие
// от watch следит за соединением всё время его жизни.
func (s *Server) watchCut(ctx context.Context, host string, up, down, lastDown *atomic.Int64, partial *atomic.Bool, drop func()) {
	ticker := time.NewTicker(s.NoReply / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !partial.Load() || time.Since(time.Unix(0, lastDown.Load())) < s.NoReply {
			continue
		}
		s.warn("прокси Discord: соединение оборвано для повтора", "узел", host, "причина", "ответ узла замер посреди записи", "отправлено", up.Load(), "получено", down.Load())
		drop()
		return
	}
}

// requestBytes — отправленное клиентом без ответа крупнее этого считается
// запросом, на который узел обязан ответить. Служебные записи (подтверждение
// настроек HTTP/2, пинг) мельче и ответа не требуют.
const requestBytes = 200

// quietRequestBytes и quietReplyBytes описывают соединение, где клиент после
// рукопожатия отправил запрос, а узел прислал лишь билеты сеанса и настройки.
const (
	quietRequestBytes = 300
	quietReplyBytes   = 1024
	quietDropWindow   = 10 * time.Minute
	quietDropLimit    = 3
)

// liveSocketAnswers — столько ответов узла отличают живой обмен от билетов
// сеанса, пришедших после первого запроса.
const liveSocketAnswers = 3

func liveSocket(host string, answers int64) bool {
	return answers >= liveSocketAnswers && strings.HasSuffix(strings.ToLower(host), ".discord.media")
}

// allowQuietDrop ограничивает обрывы таких соединений: так же выглядит и
// исправное соединение, открытое клиентом про запас.
func (s *Server) allowQuietDrop(host string) bool {
	allowed := false
	s.track(host, func(st *hostStats) {
		now := time.Now()
		kept := st.idleDrops[:0]
		for _, at := range st.idleDrops {
			if now.Sub(at) < quietDropWindow {
				kept = append(kept, at)
			}
		}
		st.idleDrops = kept
		if len(kept) < quietDropLimit {
			st.idleDrops = append(st.idleDrops, now)
			allowed = true
		}
	})
	return allowed
}

// stallChecks — сколько интервалов NoReply соединение наблюдается: начало
// обмена либо проходит за это время, либо уже не пройдёт.
const stallChecks = 6

// watch обрывает соединение, застрявшее в начале обмена TLS:
//   - узел не ответил на приветствие клиента;
//   - узел начал отвечать и замолчал, не дав клиенту завершить рукопожатие;
//   - клиент завершил рукопожатие, а узел после этого не прислал ни байта;
//   - узел не отвечает на первый запрос клиента после рукопожатия.
//
// Живой узел присылает свою часть рукопожатия разом, а на его завершение
// сразу отвечает билетами сеанса и настройками HTTP/2, поэтому тишина в любой
// из этих точек означает обмен, замороженный по дороге.
func (s *Server) watch(ctx context.Context, host string, timeout time.Duration, silentOnly bool, up, down, lastUp, lastDown, flight, pending, asked, answers *atomic.Int64, finished *atomic.Bool, drop func()) {
	ticker := time.NewTicker(timeout / 2)
	defer ticker.Stop()
	for range stallChecks * 2 {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		sent, got := up.Load(), down.Load()
		if silentOnly && got != 0 {
			return
		}
		if sent == 0 || time.Since(time.Unix(0, lastUp.Load())) < timeout {
			continue
		}
		reason := ""
		switch {
		case got == 0:
			reason = "узел не ответил"
		case finished.Load():
			switch {
			case got <= flight.Load():
				reason = "узел молчит после рукопожатия"
			case liveSocket(host, answers.Load()):
				// Постоянное соединение голосового узла: клиент шлёт по нему
				// сообщения, на которые узел и не должен отвечать, а зависшее
				// клиент замечает сам по пропущенному heartbeat.
				continue
			case pending.Load() >= requestBytes:
				reason = "узел не отвечает на запрос"
			case sent-asked.Load() >= quietRequestBytes && got-flight.Load() < quietReplyBytes &&
				time.Since(time.Unix(0, lastDown.Load())) >= 2*timeout && s.allowQuietDrop(host):
				// Билеты сеанса узел шлёт сам, и они приходят уже после запроса
				// клиента, поэтому pending обнулён, хотя ответа на запрос нет.
				reason = "после рукопожатия пришло только служебное начало, ответа на запрос нет"
			default:
				continue
			}
		case time.Since(time.Unix(0, lastDown.Load())) >= timeout:
			reason = "ответ узла оборвался посреди рукопожатия"
		default:
			continue
		}
		s.warn("прокси Discord: соединение оборвано для повтора", "узел", host, "причина", reason, "отправлено", sent, "получено", got)
		drop()
		return
	}
}

func (s *Server) warn(msg string, args ...any) {
	if s.Logger != nil {
		s.Logger.Warn(msg, args...)
	}
}

// passthroughTarget допускает любой узел, но только по HTTPS-порту.
func passthroughTarget(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port != "443" {
		return "", fmt.Errorf("адрес не подходит для сквозного соединения")
	}
	return net.JoinHostPort(host, port), nil
}

func writeError(w io.Writer, status int) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
}
