package ruguard

import (
	"strings"
	"sync"
)

var ruZones = []string{".ru", ".su", ".xn--p1ai", ".рф", ".xn--80adxhks", ".москва", ".xn--p1acf", ".рус", ".moscow", ".tatar"}

var ruServices = []string{
	"vk.com", "vk.me", "vk.cc", "vkuser.net", "vkuservideo.net", "vk-cdn.net", "userapi.com", "vkvideo.com", "okcdn.com",
	"yandex.com", "yandex.net", "yandex.cloud", "yandex.kz", "yandex.by", "yastatic.net", "yandexcloud.net", "ya.cc", "dzeninfra.net",
	"mycdn.me", "imgsmail.com", "sberbank.com", "sber.me", "sbrf.com", "tbank-online.com", "tinkoff.com", "tochka.com",
	"ozone.com", "ozonusercontent.com", "wbstatic.net", "wbbasket.com", "avito.st", "2gis.com", "kaspersky.com", "rt.com", "mts.com",
}

var (
	extraMu       sync.RWMutex
	extraZones    []string
	extraServices []string
)

// ApplyRules installs additional Russian zones and service domains from a
// signed rules bundle. Built-in ruZones and ruServices remain active as an
// immutable floor so a bundle can never weaken core protection.
func ApplyRules(zones, services []string) {
	normZones := make([]string, 0, len(zones))
	for _, z := range zones {
		z = strings.ToLower(strings.TrimSpace(z))
		if z != "" {
			normZones = append(normZones, z)
		}
	}
	normServices := make([]string, 0, len(services))
	for _, s := range services {
		s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
		if s != "" {
			normServices = append(normServices, s)
		}
	}
	extraMu.Lock()
	extraZones = normZones
	extraServices = normServices
	extraMu.Unlock()
}

// IsRussian сообщает, относится ли домен к российским зонам или сервисам.
func IsRussian(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "*")
	d = strings.Trim(d, ".")
	if d == "" {
		return false
	}
	for _, zone := range ruZones {
		if strings.HasSuffix(d, zone) || d == strings.TrimPrefix(zone, ".") {
			return true
		}
	}
	for _, service := range ruServices {
		if d == service || strings.HasSuffix(d, "."+service) {
			return true
		}
	}
	extraMu.RLock()
	zones, services := extraZones, extraServices
	extraMu.RUnlock()
	for _, zone := range zones {
		if strings.HasSuffix(d, zone) || d == strings.TrimPrefix(zone, ".") {
			return true
		}
	}
	for _, service := range services {
		if d == service || strings.HasSuffix(d, "."+service) {
			return true
		}
	}
	return false
}
