// Package passstat считает чужие пакеты: перехваченные, но не наши и
// возвращённые в сеть без изменений. По счётчику и самой долгой задержке в
// строке самочувствия видно, задерживает ли Evasion трафик других программ.
package passstat

import (
	"sync/atomic"
	"time"
)

var (
	count atomic.Int64
	most  atomic.Int64
)

// Record отмечает один чужой пакет, который пробыл в Evasion d.
func Record(d time.Duration) {
	count.Add(1)
	ns := int64(d)
	for {
		cur := most.Load()
		if ns <= cur || most.CompareAndSwap(cur, ns) {
			return
		}
	}
}

// Take возвращает число чужих пакетов и самую долгую задержку с прошлого
// вызова и обнуляет их.
func Take() (int64, time.Duration) {
	return count.Swap(0), time.Duration(most.Swap(0))
}
