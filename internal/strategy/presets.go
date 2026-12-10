package strategy

import (
	"strings"
	"sync"

	"github.com/fitting-1c/evasion/internal/tlsfake"
)

// Имена пресетов фейковой нагрузки. Каждый — полный безобидный TLS ClientHello
// с конкретным SNI. Кладётся в фейковый пакет приёма «fake», чтобы DPI отнёс
// соединение к безобидному домену, а настоящий SNI (например discord.media)
// собрать не смог.
//
// Разные пресеты существуют, чтобы:
//   - размывать сигнатуру «одинаковый ClientHello у всех клиентов провайдера»
//     (один статичный пресет сам становится маркером обхода);
//   - подбирать нейтральный домен под провайдера: часть DPI агрессивнее душат
//     google (популярный флаг), часть — зарубежные SNI (российские домены
//     обходят классификацию «иностранный трафик»).
const (
	PresetTLSGoogle     = "tls_clienthello_google"
	PresetTLSCloudflare = "tls_clienthello_cloudflare"
	PresetTLSApple      = "tls_clienthello_apple"
	PresetTLSMicrosoft  = "tls_clienthello_microsoft"
	PresetTLSYandex     = "tls_clienthello_yandex"
	PresetTLSVK         = "tls_clienthello_vk"
	// PresetTLSCover681 — cover-ClientHello размером до 681 байта.
	PresetTLSCover681 = "tls_cover_681"
	// Варианты с тем же пределом размера, но с другими SNI.
	PresetTLSCover681Apple     = "tls_cover_681_apple"
	PresetTLSCover681Microsoft = "tls_cover_681_microsoft"
	PresetTLSCover681Yandex    = "tls_cover_681_yandex"
	// PresetTLSCover568VK — cover до 568 байт для tcp_overlap с offset.
	PresetTLSCover568VK = "tls_cover_568_vk"
)

// fakePresets — реестр именованных нагрузок фейка. Это не настройка, а свойства
// приёма: содержимое собрано в коде (tlsfake), а конфиг ссылается на него по
// имени, чтобы не нести base64-блоб и не расходиться с единственным источником.
// Добавление пресета — одна строка здесь; всё остальное (валидация, сборка
// плана) работает по этому реестру.
type fakePreset struct {
	sni   string
	cover int
}

var fakePresets = map[string]fakePreset{
	PresetTLSGoogle:            {sni: "www.google.com"},
	PresetTLSCloudflare:        {sni: "www.cloudflare.com"},
	PresetTLSApple:             {sni: "www.apple.com"},
	PresetTLSMicrosoft:         {sni: "www.microsoft.com"},
	PresetTLSYandex:            {sni: "ya.ru"},
	PresetTLSVK:                {sni: "vk.com"},
	PresetTLSCover681:          {sni: "www.google.com", cover: 681},
	PresetTLSCover681Apple:     {sni: "www.apple.com", cover: 681},
	PresetTLSCover681Microsoft: {sni: "www.microsoft.com", cover: 681},
	PresetTLSCover681Yandex:    {sni: "ya.ru", cover: 681},
	PresetTLSCover568VK:        {sni: "vk.com", cover: 568},
}

// FakePresetNames возвращает имена всех зарегистрированных пресетов в
// детерминированном порядке. Нужно для диагностики (`evasion doctor`) и для
// генератора стратегий — чтобы перебор был воспроизводим.
func FakePresetNames() []string {
	names := []string{
		PresetTLSGoogle,
		PresetTLSCloudflare,
		PresetTLSApple,
		PresetTLSMicrosoft,
		PresetTLSYandex,
		PresetTLSVK,
		PresetTLSCover681,
		PresetTLSCover681Apple,
		PresetTLSCover681Microsoft,
		PresetTLSCover681Yandex,
		PresetTLSCover568VK,
	}
	return names
}

// coverPresetNames — cover-пресеты для перекрытия хвоста.
var coverPresetNames = []string{
	PresetTLSCover681,
	PresetTLSCover681Apple,
	PresetTLSCover681Microsoft,
	PresetTLSCover681Yandex,
}

// CoverPresetNames возвращает имена cover-пресетов в детерминированном порядке.
func CoverPresetNames() []string {
	out := make([]string, len(coverPresetNames))
	copy(out, coverPresetNames)
	return out
}

const MaxTCPFakePayload = 1400

func FakePreset(name string) ([]byte, bool) {
	return FakePresetBounded(name, MaxTCPFakePayload)
}

// HasFakePreset checks a name without generating a randomized ClientHello.
func HasFakePreset(name string) bool {
	_, ok := fakePresets[name]
	return ok
}

// FakePresetBounded generates a fresh preset within the given payload budget.
func FakePresetBounded(name string, budget int) ([]byte, bool) {
	return FakePresetVariant(name, budget, 0)
}

var fakeVariantHosts = [...]string{"www.google.com", "www.cloudflare.com", "www.apple.com", "www.microsoft.com"}

const FakeVariantCount = len(fakeVariantHosts)

var (
	fakeVariantMu     sync.RWMutex
	customFakeSNIList []string
)

// SetFakeVariantHosts overrides the SNI candidates used for fake TLS ClientHello
// variants from a signed rules bundle. Passing an empty slice restores defaults.
func SetFakeVariantHosts(hosts []string) {
	cleaned := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			cleaned = append(cleaned, h)
		}
	}
	fakeVariantMu.Lock()
	customFakeSNIList = cleaned
	fakeVariantMu.Unlock()
}

func fakeVariantHost(variant int) (string, bool) {
	fakeVariantMu.RLock()
	custom := customFakeSNIList
	fakeVariantMu.RUnlock()
	if len(custom) > 0 {
		if variant > 0 && variant < len(custom) {
			return custom[variant], true
		}
		return "", false
	}
	if variant > 0 && variant < FakeVariantCount {
		return fakeVariantHosts[variant], true
	}
	return "", false
}

// FakePresetVariant retains each preset's budget while varying default templates.
func FakePresetVariant(name string, budget, variant int) ([]byte, bool) {
	p, ok := fakePresets[name]
	if !ok {
		return nil, false
	}
	budget = min(budget, MaxTCPFakePayload)
	if p.cover > 0 {
		budget = min(budget, p.cover)
	}
	if name == PresetTLSGoogle || name == PresetTLSCover681 || name == PresetTLSCover568VK {
		if host, ok := fakeVariantHost(variant); ok {
			if hello, ok := tlsfake.FreshClientHello(host, budget, p.cover > 0); ok {
				return hello, true
			}
		}
	}
	return tlsfake.FreshClientHello(p.sni, budget, p.cover > 0)
}

func CoverPresetLimit(name string) int { return fakePresets[name].cover }

func (p fakePreset) maxSize() int {
	if p.cover > 0 {
		return p.cover
	}
	return MaxTCPFakePayload
}

// MinOverlapPayload — наименьшая длина ClientHello, к которой применим
// tcp_overlap с любым cover-пресетом: cover обязан быть короче нагрузки.
var MinOverlapPayload = func() int {
	n := 0
	for _, name := range coverPresetNames {
		n = max(n, tlsfake.MinFreshCoverSize(fakePresets[name].sni))
	}
	return n + 1
}()
