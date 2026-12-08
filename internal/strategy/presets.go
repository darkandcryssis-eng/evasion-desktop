package strategy

import (
	"crypto/rand"
	mrand "math/rand/v2"
	"sort"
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
	// PresetTLSCover681 — 681-байтный ClientHello фиксированного размера,
	// используется приёмом ActionTCPOverlap как «прикрытие» (cover) настоящего
	// ClientHello. Содержит стандартный браузерный набор расширений и шифров
	// — валидная форма протокола, пропускаемая обычными DPI без претензий.
	//
	// Отличается от прочих TLS-пресетов (PresetTLSGoogle, PresetTLSApple,
	// ...) тем, что имеет ФИКСИРОВАННЫЙ размер 681 байт. Для TCP overlap
	// это критично: смещение второго пакета вычисляется как L - M, где
	// M — длина cover-пресета, L — длина настоящего ClientHello. При
	// изменении размера пресета сервер начнёт получать неверные байты в
	// overlap-зоне и рукопожатие сорвётся.
	PresetTLSCover681 = "tls_cover_681"
	// Варианты cover-пресета того же фиксированного размера 681 байт, но с
	// другими SNI. Нужны, чтобы один google-cover на всех соединениях не стал
	// сам по себе сигнатурой обхода (см. tlsfake/cover681_variants.go). Для
	// ActionTCPOverlap взаимозаменяемы с PresetTLSCover681: размер тот же,
	// меняется только имя в SNI, под которое DPI классифицирует соединение.
	PresetTLSCover681Apple     = "tls_cover_681_apple"
	PresetTLSCover681Microsoft = "tls_cover_681_microsoft"
	PresetTLSCover681Yandex    = "tls_cover_681_yandex"
	// PresetTLSCover568VK — 568-байтный cover с SNI vk.com для разреза с
	// перекрытием (tcp_overlap с offset), второй узор для узлов Discord. В
	// coverPresetNames не входит:
	// перекрытие конца нагрузки рассчитано на 681 байт.
	PresetTLSCover568VK = "tls_cover_568_vk"
)

// fakePresets — реестр именованных нагрузок фейка. Это не настройка, а свойства
// приёма: содержимое собрано в коде (tlsfake), а конфиг ссылается на него по
// имени, чтобы не нести base64-блоб и не расходиться с единственным источником.
// Добавление пресета — одна строка здесь; всё остальное (валидация, сборка
// плана) работает по этому реестру.
var fakePresets = map[string][]byte{
	PresetTLSGoogle:     tlsfake.GoogleClientHello(),
	PresetTLSCloudflare: tlsfake.CloudflareClientHello(),
	PresetTLSApple:      tlsfake.AppleClientHello(),
	PresetTLSMicrosoft:  tlsfake.MicrosoftClientHello(),
	PresetTLSYandex:     tlsfake.YandexClientHello(),
	PresetTLSVK:         tlsfake.VKClientHello(),
	PresetTLSCover681:   tlsfake.CoverClientHello681(),

	PresetTLSCover681Apple:     tlsfake.CoverClientHello681Apple(),
	PresetTLSCover681Microsoft: tlsfake.CoverClientHello681Microsoft(),
	PresetTLSCover681Yandex:    tlsfake.CoverClientHello681Yandex(),
	PresetTLSCover568VK:        tlsfake.CoverClientHello568VK(),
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

func lookupFake(name string) ([]byte, bool) {
	if b, ok := fakePresets[name]; ok {
		return b, true
	}
	if extra := fakeExtra.Load(); extra != nil {
		b, ok := (*extra)[name]
		return b, ok
	}
	return nil, false
}

// coverPresetNames — cover-пресеты фиксированного размера (681 байт),
// пригодные как прикрытие для ActionTCPOverlap. Отличаются от обычных
// TLS-пресетов (google/apple/...) тем, что имеют ЕДИНЫЙ фиксированный размер,
// от которого зависит механика overlap (смещение cover = L - M). Порядок
// детерминирован — от него зависит воспроизводимость перебора генератором.
var coverPresetNames = []string{
	PresetTLSCover681,
	PresetTLSCover681Apple,
	PresetTLSCover681Microsoft,
	PresetTLSCover681Yandex,
}

// CoverPresetNames возвращает имена cover-пресетов фиксированного размера для
// ActionTCPOverlap в детерминированном порядке. Нужно генератору стратегий:
// при мутации tcp_overlap перебирается именно этот набор (а не все пресеты
// фейка), потому что только фиксированный размер сохраняет корректность
// overlap-перекрытия. Возвращается копия — реестр неизменяем.
func CoverPresetNames() []string {
	out := make([]string, len(coverPresetNames))
	copy(out, coverPresetNames)
	return out
}

// FakePreset возвращает нагрузку пресета по имени и признак, что имя известно.
// Срез — копия: реестр неизменяем, а план (desync) волен владеть своей копией.
func FakePreset(name string) ([]byte, bool) {
	b, ok := lookupFake(name)
	if !ok {
		return nil, false
	}
	out := make([]byte, len(b))
	copy(out, b)
	// Каждый вызов — свежие random, session_id и key_share: одинаковые байты
	// фейка на всех соединениях служат DPI сигнатурой инструмента. Пресеты не
	// TLS (если появятся) Refresh не трогает.
	tlsfake.Refresh(out, fillRandom)
	return out, true
}

// fillRandom заполняет срез криптостойкими случайными байтами. crypto/rand
// с Go 1.24 не возвращает ошибок и на сотне байт стоит доли микросекунды.
func fillRandom(b []byte) { _, _ = rand.Read(b) }

// coverSNI — SNI каждого cover-пресета; по нему BuildCoverSized собирает
// укороченный cover той же «личности» для коротких ClientHello.
var coverSNI = map[string]string{
	PresetTLSCover681:          "www.google.com",
	PresetTLSCover681Apple:     "www.apple.com",
	PresetTLSCover681Microsoft: "www.microsoft.com",
	PresetTLSCover681Yandex:    "ya.ru",
}

// CoverPresetSized возвращает cover-пресет name, собранный ровно size байт.
// false — пресет не cover или size меньше минимального для его SNI.
func CoverPresetSized(name string, size int) ([]byte, bool) {
	sni, ok := coverSNI[name]
	if !ok {
		return nil, false
	}
	if host := variantHost(name); host != "" {
		if b, ok := tlsfake.BuildCoverSized(host, size); ok {
			return b, true
		}
	}
	return tlsfake.BuildCoverSized(sni, size)
}

// fakeVary — включено ли разнообразие фейков по соединениям. Включает движок
// при запуске; по умолчанию выключено, чтобы сборка плана в тестах и при
// воспроизведении записи давала канонические пресеты.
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

// fakePadMax — наибольшая добавка padding к фейку переменного размера.
const fakePadMax = 96

func variantHost(name string) string {
	hosts := fakeFamilies[name]
	if !fakeVary.Load() || len(hosts) == 0 {
		return ""
	}
	return hosts[mrand.IntN(len(hosts))]
}

// fixedSizePreset — пресеты, длина которых входит в механику приёма
// (tcp_overlap считает смещение по ней): у них меняется только имя.
func fixedSizePreset(name string) bool {
	_, cover := coverSNI[name]
	return cover || name == PresetTLSCover568VK
}

// FakePresetVariant — нагрузка пресета для одного соединения. С включённым
// разнообразием встроенный пресет получает своё имя из той же «личности» и,
// если размер не фиксирован, свою длину (padding); у пресетов фиксированного
// размера длина сохраняется байт в байт. Пресеты из файла и выключенное
// разнообразие — как FakePreset.
func FakePresetVariant(name string) ([]byte, bool) {
	base, ok := FakePreset(name)
	host := variantHost(name)
	if !ok || host == "" {
		return base, ok
	}
	if fixedSizePreset(name) {
		if b, ok := tlsfake.BuildCoverSized(host, len(base)); ok {
			noteFakeVariant(host, len(b))
			return b, true
		}
		return base, true
	}
	b := tlsfake.ClientHelloPadded(host, mrand.IntN(fakePadMax+1))
	noteFakeVariant(host, len(b))
	return b, true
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
	for _, sni := range coverSNI {
		n = max(n, tlsfake.MinCoverSize(sni))
	}
	return n + 1
}()
