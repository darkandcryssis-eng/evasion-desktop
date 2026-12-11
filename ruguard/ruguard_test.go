package ruguard

import "testing"

func TestIsRussianExpandedBanksGovMarketplaces(t *testing.T) {
	protected := []string{
		// National zones & state portals
		"gosuslugi.ru", "esia.gosuslugi.ru", "nalog.gov.ru", "cbr.ru", "qr.nspk.ru",
		"xn--80ajghhoc2aj1c8b.xn--p1ai", "mos.ru",
		// Banks & payments (both .ru and non-.ru)
		"online.sberbank.ru", "sberbank.com", "tbank.ru", "tbank.com", "id.tbank.ru",
		"online.vtb.ru", "vtb.com", "alfabank.ru", "alfabank.com", "gazprombank.ru",
		"gazprombank.com", "nspk.com", "mironline.com", "yoomoney.com", "tochka.com",
		// Marketplaces & delivery
		"ozon.ru", "ozon.com", "cdn1.ozone.com", "wildberries.ru", "wildberries.com",
		"basket-01.wbbasket.com", "img.wbstatic.net", "avito.ru", "55.img.avito.st",
		"cdek.com", "lamoda.com",
		// Telecoms & social
		"vk.com", "api.vk.me", "yandex.com", "yastatic.net", "mts.com", "megafon.com",
	}
	for _, d := range protected {
		if !IsRussian(d) {
			t.Errorf("expected protected RF domain: %q", d)
		}
	}

	nonRussian := []string{
		"youtube.com", "www.youtube.com", "rr1---sn-4g5e6nsz.googlevideo.com",
		"discord.com", "gateway.discord.gg", "cdn.discordapp.com",
		"instagram.com", "www.threads.net", "telegram.org", "kws2.web.telegram.org",
		"cloudflare.com", "github.com", "google.com",
	}
	for _, d := range nonRussian {
		if IsRussian(d) {
			t.Errorf("false positive on non-Russian domain: %q", d)
		}
	}
}

func TestApplyRulesExtendsWithoutWeakeningFloor(t *testing.T) {
	t.Cleanup(func() { ApplyRules(nil, nil) })
	ApplyRules([]string{".customru"}, []string{"extra-rf-bank.example"})
	if !IsRussian("portal.customru") || !IsRussian("api.extra-rf-bank.example") {
		t.Fatal("hot-updated ruguard rules not applied")
	}
	ApplyRules(nil, nil)
	if IsRussian("api.extra-rf-bank.example") {
		t.Fatal("cleared extra rule still active")
	}
	if !IsRussian("gosuslugi.ru") || !IsRussian("tbank.com") {
		t.Fatal("built-in ruguard floor weakened")
	}
}
