package tgproxy

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Страж маршрутов: пока прокси работает, раз в guardianInterval проверяет
// каналы к тем дата-центрам, где реально был трафик, и держит тёплый пул
// полным. После обрыва канала просыпается по сигналу почти сразу — так
// следующее подключение Telegram получает готовый проверенный маршрут,
// не дожидаясь полного перебора.
const guardianInterval = 40 * time.Second
const guardianSignalCooldown = 5 * time.Second

func (s *Server) guardian() {
	defer s.wg.Done()
	ticker := time.NewTicker(guardianInterval)
	defer ticker.Stop()
	var lastSignal time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.guardianPass()
		case <-s.guardianSignal:
			if time.Since(lastSignal) < guardianSignalCooldown {
				continue
			}
			lastSignal = time.Now()
			// Короткая пауза, чтобы каскад одновременных обрывов
			// не превратился в шквал проверок.
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			s.guardianPass()
		}
	}
}

func (s *Server) guardianPass() {
	defer s.router.pruneRetiredCommunityRoutes()
	for _, key := range s.usedKeysSnapshot() {
		if s.ctx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
		s.router.probeRoutes(ctx, key.dc, key.media, 3)
		cancel()
		if s.ctx.Err() != nil {
			return
		}
		s.router.warmBest(key.dc, key.media)
	}
}

func (s *Server) usedKeysSnapshot() []poolKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]poolKey, 0, len(s.usedKeys))
	priority := s.guardianPriority
	if _, ok := s.usedKeys[priority]; ok {
		keys = append(keys, priority)
	}
	s.guardianPriority = poolKey{}
	for key := range s.usedKeys {
		if key != priority {
			keys = append(keys, key)
		}
	}
	return keys
}

// pingGuardian будит стража без блокировки вызывающего.
func (s *Server) pingGuardian(keys ...poolKey) {
	if len(keys) != 0 {
		s.mu.Lock()
		s.guardianPriority = keys[0]
		s.mu.Unlock()
	}
	select {
	case s.guardianSignal <- struct{}{}:
	default:
	}
}

func (r *router) retain(candidate route) func() {
	r.mu.Lock()
	r.known[candidate.id] = candidate
	r.active[candidate.id]++
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.active[candidate.id]--
		if r.active[candidate.id] == 0 {
			delete(r.active, candidate.id)
		}
		r.mu.Unlock()
	}
}

func (r *router) pruneRetiredCommunityRoutes() {
	if !r.community {
		return
	}
	r.pool.mu.Lock()
	defer r.pool.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	domains := make(map[string]bool)
	for _, domain := range r.domains.all() {
		domains[domain] = true
	}
	warm := make(map[string]bool)
	for _, items := range r.pool.idle {
		for _, item := range items {
			warm[item.route.id] = true
		}
	}
	for id, candidate := range r.known {
		domain := strings.TrimPrefix(candidate.host, fmt.Sprintf("kws%d.", candidate.dc))
		if !candidate.community || domains[domain] || warm[id] || r.active[id] != 0 || r.health[id].inflight != 0 {
			continue
		}
		delete(r.known, id)
		delete(r.health, id)
		if r.cache != nil {
			r.cache.forget(id)
		}
	}
}

// replyTimeoutFor подбирает ожидание первого ответа по известной
// латентности маршрута: живой маршрут отвечает быстро, а зависший
// канал-«чёрная дыра» не должен держать клиента все base секунд.
func replyTimeoutFor(base, hint time.Duration) time.Duration {
	if hint <= 0 {
		return base
	}
	timeout := 4 * hint
	if timeout < 2500*time.Millisecond {
		timeout = 2500 * time.Millisecond
	}
	if timeout > base {
		timeout = base
	}
	return timeout
}

// refreshDomains повторяет upstream-обновление CF-доменов раз в час.
// Скачиваются только доменные имена; ошибка сети не затрагивает встроенный пул.
func (s *Server) refreshDomains() {
	defer s.wg.Done()
	client := communityHTTPClient()
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	refresh := func() {
		ctx, cancel := context.WithTimeout(s.ctx, 24*time.Second)
		domains, err := fetchCommunityDomainsFromSources(ctx, client, communityDomainSources)
		cancel()
		if err == nil && s.router.domains.replace(domains) && s.ctx.Err() == nil {
			s.log("INFO", "Резервные маршруты Telegram обновлены", fmt.Sprintf("%d доменов", len(domains)))
			s.pingGuardian()
		}
	}
	refresh()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}
