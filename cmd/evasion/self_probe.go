package main

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/netbind"
)

// selfProbeLinger — сколько порт закрытой проверки остаётся помеченным:
// признак зависания приходит позже закрытия соединения.
const selfProbeLinger = 30 * time.Second

// selfProbePorts — локальные порты соединений, которые открыла сама программа
// для проверки адресов. Перехват под ними тоже работает, но их срыв (адрес
// заморожен) не должен сдвигать ротацию стратегий живого трафика.
var selfProbePorts sync.Map // uint16 → struct{}

func selfProbePort(port uint16) bool {
	_, ok := selfProbePorts.Load(port)
	return ok
}

// selfProbeDial помечает соединения dial как проверочные.
func selfProbeDial(dial netbind.DialContextFunc) netbind.DialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok || local.Port <= 0 || local.Port > 0xffff {
			return conn, nil
		}
		port := uint16(local.Port)
		selfProbePorts.Store(port, struct{}{})
		return &selfProbeConn{Conn: conn, port: port}, nil
	}
}

type selfProbeConn struct {
	net.Conn
	port uint16
	once sync.Once
}

func (c *selfProbeConn) Close() error {
	c.once.Do(func() {
		time.AfterFunc(selfProbeLinger, func() { selfProbePorts.Delete(c.port) })
	})
	return c.Conn.Close()
}
