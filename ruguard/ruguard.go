// Package ruguard is the single source of truth for protecting Russian national
// zones, banks, SBP/NSPK, Gosuslugi, marketplaces, and domestic infrastructure
// from ever entering DPI-desync or tunnel-reserve scope in both engine and UI.
package ruguard

import (
	"strings"
	"sync"
)

var ruZones = []string{
	".ru", ".su", ".xn--p1ai", ".рф", ".xn--80adxhks", ".москва",
	".xn--p1acf", ".рус", ".moscow", ".tatar", ".xn--80asehdb", ".онлайн",
	".xn--80aswg", ".сайт",
}

// ruServices covers Russian banks, payment systems (SBP/NSPK/Mir), government
// portals, marketplaces, telecoms, and domestic platforms hosted on non-RU TLDs.
// (Domains in .ru/.рф/.su are already covered unconditionally by ruZones.)
var ruServices = []string{
	// Social & media
	"vk.com", "vk.me", "vk.cc", "vkuser.net", "vkuservideo.net", "vk-cdn.net",
	"userapi.com", "vkvideo.com", "okcdn.com", "ok.me", "mycdn.me", "imgsmail.com",
	"kinopoisk.com", "rutube.com", "ivi.tv",
	// Yandex & cloud
	"yandex.com", "yandex.net", "yandex.cloud", "yandex.kz", "yandex.by",
	"yastatic.net", "yandexcloud.net", "ya.cc", "dzeninfra.net",
	// Banks, SBP & payments
	"sberbank.com", "sber.me", "sbrf.com", "sberdevices.com",
	"tbank.com", "tbank-online.com", "tinkoff.com", "t-static.net",
	"vtb.com", "vtb.online", "alfabank.com", "alfabank.org",
	"gazprombank.com", "raif.me", "sovcombank.com", "psbank.com",
	"pochtabank.com", "rshb.com", "mkb.com", "tochka.com",
	"mtsbank.com", "ozonbank.com", "wb-bank.com",
	"nspk.com", "mironline.com", "yoomoney.com",
	// Marketplaces, classifieds & logistics
	"ozon.com", "ozone.com", "ozonusercontent.com", "ozoncdn.com",
	"wildberries.com", "wildberries.by", "wildberries.kz",
	"wbstatic.net", "wbbasket.com", "wb.me",
	"avito.st", "avito.com", "lamoda.com", "lamoda.by", "lamoda.kz",
	"cdek.com", "boxberry.com", "kuper.com", "samokat.com", "magnit.com",
	// Telecoms, security, maps & hosting
	"2gis.com", "kaspersky.com", "drweb.com", "astralinux.com",
	"rt.com", "rostelecom.com", "mts.com", "megafon.com", "beeline.com", "t2.com",
	"timeweb.cloud", "selectel.org",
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

// IsRussian reports whether domain belongs to Russian national zones or
// protected domestic services (banks, SBP, Gosuslugi, marketplaces, etc.).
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
