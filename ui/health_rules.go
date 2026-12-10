package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Правила сторожа исправности обхода (health_watch.go) — без сети и без App,
// чтобы их можно было проверить тестами.
//
// Отчёт «обход не помогает» уходит, только когда сбой настоящий:
//   - обход включён и прогрет (healthWarmup);
//   - обычный интернет работает: контрольный российский сайт отвечает;
//   - один и тот же сервис не работает в нескольких проверках подряд
//     дольше healthPersist.
//
//   - живой трафик к сервису за время между проверками не идёт удачно:
//     если движок видит, что соединения браузера и приложений к сервису
//     проходят, не прошла только фоновая проверка (liveTrafficWorks).
//
// Разовая ошибка, медленный ответ или пропавший интернет отчёта не дают.

const (
	healthWarmup   = 3 * time.Minute // после включения обхода
	healthInterval = 4 * time.Minute // между проверками
	healthPersist  = 8 * time.Minute // сколько сервис должен лежать подряд
)

// healthSample — итог одной проверки.
type healthSample struct {
	At       time.Time
	Network  bool              // контрольный сайт отвечает
	Failing  map[string]string // id сервиса → что именно не работает
	ViaProxy map[string]bool
}

// healthTracker помнит, с какой проверки каждый сервис не работает подряд.
type healthTracker struct {
	since  map[string]time.Time
	detail map[string]string
}

// observe учитывает проверку и возвращает сервисы, которые не работают
// дольше persist, — отсортированные id. Пропавший интернет сбрасывает всё:
// это не сбой обхода.
func (t *healthTracker) observe(s healthSample, persist time.Duration) []string {
	if t.since == nil {
		t.since, t.detail = map[string]time.Time{}, map[string]string{}
	}
	if !s.Network {
		clear(t.since)
		clear(t.detail)
		return nil
	}
	for id := range t.since {
		if _, still := s.Failing[id]; !still {
			delete(t.since, id)
			delete(t.detail, id)
		}
	}
	var broken []string
	for id, detail := range s.Failing {
		first, ok := t.since[id]
		if !ok {
			t.since[id], first = s.At, s.At
		}
		t.detail[id] = detail
		if s.At.Sub(first) >= persist {
			broken = append(broken, id)
		}
	}
	sort.Strings(broken)
	return broken
}

// reset забывает всё — обход выключили или перезапустили.
func (t *healthTracker) reset() {
	clear(t.since)
	clear(t.detail)
}

// healthNames — понятные имена сервисов для заголовка отчёта. Заголовок
// одинаков для одной и той же поломки, поэтому повторы склеиваются.
var healthNames = map[string]string{
	"discord-api":     "Discord · API",
	"discord-gateway": "Discord · события",
	"discord-cdn":     "Discord · CDN",
	"discord-voice":   "Discord · голос",
	"instagram-web":   "Instagram",
	"threads-web":     "Threads",
	"youtube":         "YouTube",
	"telegram":        "Telegram",
	"telegram-media":  "Telegram · медиа",
	"telegram-calls":  "Telegram · звонки",
}

func healthSummary(broken []string, persist time.Duration, viaProxy map[string]bool) string {
	minutes := int(persist.Minutes())
	prefix := "Не работает дольше"
	names := make([]string, 0, len(broken))
	for _, id := range broken {
		name := healthNames[id]
		if name == "" {
			name = id
		}
		if viaProxy[id] {
			if len(broken) == 1 {
				return fmt.Sprintf("Фоновая проверка через прокси не проходит дольше %d мин: %s", minutes, name)
			}
			prefix = "Сбой дольше"
			name += " · фоновая проверка через прокси"
		}
		names = append(names, name)
	}
	return fmt.Sprintf("%s %d мин: %s", prefix, minutes, strings.Join(names, ", "))
}

// healthDetails — строки в начало журнала отчёта: что именно не прошло.
func (t *healthTracker) healthDetails(broken []string, now time.Time) []string {
	out := []string{"--- проверка сервисов ---"}
	for _, id := range broken {
		name := healthNames[id]
		if name == "" {
			name = id
		}
		out = append(out, name+": "+t.detail[id]+" (не работает с "+t.since[id].Format("15:04:05")+", сейчас "+now.Format("15:04:05")+")")
	}
	return out
}

// healthLiveService — какому сервису в диагностике соединений движка
// (state/conndiag.json) соответствует проверка. Шлюза событий Discord здесь
// нет: в диагностике он не отделён от API и CDN, и их удачный трафик не
// значит, что клиент может подключиться.
var healthLiveService = map[string]string{
	"discord-api":   "Discord",
	"instagram-web": "Instagram",
	"threads-web":   "Threads",
}

// liveCount — счётчики живых соединений сервиса с начала работы движка.
type liveCount struct {
	Connections int
	OK          int
	Failed      int // без ответа, сброшены или зависли
}

// healthProbeConns — сколько соединений к сервису за проверку открывает сам
// сторож. Движок видит их как обычный трафик, и не сорвавшийся на пути
// провал проверки (TLS alert, закрытый WebSocket) засчитывает удачным.
var healthProbeConns = map[string]int{
	"Discord":   3, // API, шлюз событий и CDN
	"Instagram": 1,
	"Threads":   1,
}

// liveTrafficWorks: с прошлой проверки к сервису прошли удачные соединения
// помимо соединений самого сторожа (probes), и их больше, чем сорвавшихся.
// Счётчики, ставшие меньше, значат перезапуск движка — тогда считаем с нуля.
func liveTrafficWorks(prev, cur liveCount, probes int) bool {
	if cur.Connections < prev.Connections || cur.OK < prev.OK || cur.Failed < prev.Failed {
		prev = liveCount{}
	}
	ok, failed := cur.OK-prev.OK-probes, cur.Failed-prev.Failed
	return ok > 0 && ok > failed
}

// quietLiveServices убирает из сбоев сервисы, к которым живой трафик идёт
// удачно, и возвращает их id. prev == nil — первая проверка, сравнивать не с чем.
func quietLiveServices(failing map[string]string, prev, cur map[string]liveCount) []string {
	if prev == nil || cur == nil {
		return nil
	}
	var quiet []string
	for id := range failing {
		svc, ok := healthLiveService[id]
		if !ok {
			continue
		}
		if liveTrafficWorks(prev[svc], cur[svc], healthProbeConns[svc]) {
			delete(failing, id)
			quiet = append(quiet, id)
		}
	}
	sort.Strings(quiet)
	return quiet
}

// telegramCounters — счётчики прокси Telegram между проверками.
type telegramCounters struct {
	Connections uint64
	BytesDown   uint64
	Failures    uint64
}

// telegramStuck: клиент Telegram всё время пытается подключиться (новые
// соединения и ошибки), а данные не приходят. Прокси, к которому клиент
// просто не подключался, сюда не относится.
func telegramStuck(prev, cur telegramCounters) bool {
	return cur.Connections > prev.Connections && cur.Failures > prev.Failures && cur.BytesDown == prev.BytesDown
}
