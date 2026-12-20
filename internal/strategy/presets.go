package strategy

import (
	"crypto/rand"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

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
	if extra := fakeExtra.Load(); extra != nil {
		more := make([]string, 0, len(*extra))
		for name := range *extra {
			more = append(more, name)
		}
		sort.Strings(more)
		names = append(names, more...)
	}
	return names
}

// fakeExtra — пресеты, загруженные из файла (LoadFakePresetFile). Заменяются
// целиком одной записью, читаются без блокировок.
var fakeExtra atomic.Pointer[map[string][]byte]

func lookupExtraFake(name string) ([]byte, bool) {
	if extra := fakeExtra.Load(); extra != nil {
		b, ok := (*extra)[name]
		return b, ok
	}
	return nil, false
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
	return buildFakePreset(name, DefaultLimits().MaxFakePayload, 0, false, false)
}

// HasFakePreset checks a name without generating a randomized ClientHello.
func HasFakePreset(name string) bool {
	_, ok := FakePresetMaxSize(name)
	return ok
}

func FakePresetMaxSize(name string) (int, bool) {
	return fakePresetMaxSize(name, false)
}

func fakePresetMaxSize(name string, builtinOnly bool) (int, bool) {
	if p, ok := fakePresets[name]; ok {
		if p.cover > 0 {
			return p.cover, true
		}
		return MaxTCPFakePayload, true
	}
	if builtinOnly {
		return 0, false
	}
	b, ok := lookupExtraFake(name)
	return len(b), ok
}

var fakeVariantHosts = [...]string{"www.google.com", "www.cloudflare.com", "www.apple.com", "www.microsoft.com"}

// NewFakePresetChoice selects a template seed for an entire plan.
func NewFakePresetChoice() uint64 {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return binary.LittleEndian.Uint64(buf[:])
}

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

// fakeVariantHost picks the plan's SNI variant from the signed bundle list,
// or from the built-in hosts; variant 0 keeps the preset's own SNI.
func fakeVariantHost(choice uint64) (string, bool) {
	fakeVariantMu.RLock()
	hosts := customFakeSNIList
	fakeVariantMu.RUnlock()
	if len(hosts) == 0 {
		hosts = fakeVariantHosts[:]
	}
	if variant := choice % uint64(len(hosts)); variant > 0 {
		return hosts[variant], true
	}
	return "", false
}

// FakePresetBounded reuses the plan's template choice within the packet budget.
func FakePresetBounded(name string, budget int, choice uint64, youtube bool) ([]byte, bool) {
	return buildFakePreset(name, budget, choice, youtube, fakeVary.Load())
}

func buildFakePreset(name string, budget int, choice uint64, youtube, vary bool) ([]byte, bool) {
	p, ok := fakePresets[name]
	if !ok {
		b, ok := lookupExtraFake(name)
		if !ok || len(b) > budget {
			return nil, false
		}
		return slices.Clone(b), true
	}
	budget = min(budget, MaxTCPFakePayload)
	if p.cover > 0 {
		budget = min(budget, p.cover)
	}
	host := p.sni
	family := fakeFamilies[name]
	if youtube && (name == PresetTLSGoogle || name == PresetTLSCover681 || name == PresetTLSCover568VK) {
		if variant, ok := fakeVariantHost(choice); ok {
			host = variant
		}
	} else if vary && len(family) > 0 {
		host = family[choice%uint64(len(family))]
	}
	if tlsfake.MinFreshCoverSize(host) > budget {
		host = p.sni
	}
	b, ok := tlsfake.FreshClientHello(host, budget, p.cover > 0)
	if ok && (vary || youtube) {
		noteFakeVariant(host, len(b))
	}
	return b, ok
}

func CoverPresetLimit(name string) int { return fakePresets[name].cover }

// fakeVary — включено ли разнообразие фейков по соединениям. Включает движок
// при запуске; по умолчанию используются канонические имена пресетов.
var fakeVary atomic.Bool

// SetFakeVariation включает или выключает разнообразие фейков (FakePresetVariant).
func SetFakeVariation(on bool) { fakeVary.Store(on) }

// fakeFamilies — имена той же «личности», что SNI встроенного пресета: фейк
// на каждом соединении берёт одно из них, оставаясь безобидным для DPI.
var fakeFamilies = func() map[string][]string {
	google := []string{"www.google.com", "mail.google.com", "maps.google.com", "www.gstatic.com", "fonts.gstatic.com"}
	cloudflare := []string{"www.cloudflare.com", "cdnjs.cloudflare.com", "dash.cloudflare.com"}
	apple := []string{"www.apple.com", "support.apple.com", "developer.apple.com"}
	microsoft := []string{"www.microsoft.com", "learn.microsoft.com", "support.microsoft.com"}
	yandex := []string{"ya.ru", "yandex.ru", "mail.yandex.ru"}
	vk := []string{"vk.com", "m.vk.com", "vk.ru"}
	return map[string][]string{
		PresetTLSGoogle: google, PresetTLSCloudflare: cloudflare, PresetTLSApple: apple,
		PresetTLSMicrosoft: microsoft, PresetTLSYandex: yandex, PresetTLSVK: vk,
		PresetTLSCover681: google, PresetTLSCover681Apple: apple,
		PresetTLSCover681Microsoft: microsoft, PresetTLSCover681Yandex: yandex,
		PresetTLSCover568VK: vk,
	}
}()

// FakePresetVariant выбирает имя из семейства встроенного пресета.
func FakePresetVariant(name string) ([]byte, bool) {
	return FakePresetBounded(name, DefaultLimits().MaxFakePayload, NewFakePresetChoice(), false)
}

// fakeStats — сводка разнообразия фейков для журнала.
var fakeStats struct {
	sync.Mutex
	conns          int
	hosts          map[string]struct{}
	minLen, maxLen int
}

func noteFakeVariant(host string, size int) {
	fakeStats.Lock()
	defer fakeStats.Unlock()
	if fakeStats.hosts == nil {
		fakeStats.hosts = map[string]struct{}{}
	}
	if fakeStats.conns == 0 || size < fakeStats.minLen {
		fakeStats.minLen = size
	}
	fakeStats.maxLen = max(fakeStats.maxLen, size)
	fakeStats.conns++
	fakeStats.hosts[host] = struct{}{}
}

// TakeFakeVariationStats возвращает сводку фейков, собранных с прошлого
// вызова: сколько соединений получили свой фейк, сколько разных имён и
// разброс длины, — и обнуляет её.
func TakeFakeVariationStats() (conns, hosts, minLen, maxLen int) {
	fakeStats.Lock()
	defer fakeStats.Unlock()
	conns, hosts, minLen, maxLen = fakeStats.conns, len(fakeStats.hosts), fakeStats.minLen, fakeStats.maxLen
	fakeStats.conns, fakeStats.hosts, fakeStats.minLen, fakeStats.maxLen = 0, nil, 0, 0
	return conns, hosts, minLen, maxLen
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
