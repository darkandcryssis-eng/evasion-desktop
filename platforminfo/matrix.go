// Package platforminfo provides an honest, single-source-of-truth capability
// matrix for Windows and macOS so both CLI diagnostics and the desktop UI
// report exact platform support without overpromising.
package platforminfo

import "runtime"

// Status describes the real implementation level of a feature on a given OS.
type Status string

const (
	StatusSupported   Status = "supported"
	StatusPartial     Status = "partial"
	StatusPlanned     Status = "planned"
	StatusUnsupported Status = "unsupported"
)

// Feature is one row in the platform capability matrix.
type Feature struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// Matrix returns the honest capability matrix for the requested GOOS
// ("windows", "darwin", etc.). Empty string defaults to runtime.GOOS.
func Matrix(goos string) []Feature {
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		return []Feature{
			{ID: "dpi_desync", Name: "Пакетный DPI-десинк (IPv4/IPv6)", Status: StatusSupported, Detail: "WinDivert 2.2.2: TCP/IPv4/IPv6, QUIC v1/v2, host_fake_split, multisplit, IP-фрагментация, per-flow MSS, TFO-strip"},
			{ID: "inbound_observe", Name: "Входящее наблюдение (auto_ttl / MSS / RST)", Status: StatusSupported, Detail: "Единый пассивный WinDivert SNIFF-хэндл"},
			{ID: "transparent_reserve", Name: "Прозрачный резерв сайтов (без PAC)", Status: StatusSupported, Detail: "WinDivert <-> gVisor netstack с SNI-peek и защитой от петель"},
			{ID: "dns_shield", Name: "Единый DNS-щит (DoH / DoT / резерв)", Status: StatusSupported, Detail: "Шифрованный DNS для всех сервисов + перехват UDP/53 при блокировке DNS провайдером"},
			{ID: "warp_byo", Name: "Резерв WARP (CPS / MASQUE) и BYO-шлюз", Status: StatusSupported, Detail: "Автоподбор подсетей /24 + IPv6, CPS I1-I5, опциональный локальный SOCKS5/HTTP шлюз"},
			{ID: "telegram_proxy", Name: "Прокси Telegram (MTProto / WSS / uTLS)", Status: StatusSupported, Detail: "Защита от MITM (проверка DNSName), uTLS session resumption, 1 МиБ медиа-буферы"},
			{ID: "game_proxy", Name: "Игровой прокси (per-process TCP/UDP)", Status: StatusSupported, Detail: "WinDivert <-> gVisor с фильтрацией по PID игры"},
			{ID: "auto_update", Name: "Автообновления с Ed25519-подписью", Status: StatusSupported, Detail: "Мульти-зеркала и отложенное подтверждение после готовности драйвера"},
		}
	case "darwin":
		return []Feature{
			{ID: "dpi_desync", Name: "Пакетный DPI-десинк (IPv4/IPv6)", Status: StatusSupported, Detail: "pf route-to + utun + BPF на Ethernet/Wi-Fi (IPv4 и IPv6 при наличии маршрута)"},
			{ID: "inbound_observe", Name: "Входящее наблюдение (auto_ttl / MSS / RST)", Status: StatusSupported, Detail: "Лёгкий пассивный входящий BPF (BIOCSSEESENT=0) для SYN-ACK, MSS и RST"},
			{ID: "transparent_reserve", Name: "Прозрачный резерв сайтов", Status: StatusPlanned, Detail: "На macOS резерв пока работает через локальный прокси; прозрачный редирект запланирован через NETransparentProxyProvider"},
			{ID: "dns_shield", Name: "Единый DNS-щит и локальный DNS-прокси", Status: StatusSupported, Detail: "DoH/DoT внутри сервисов + локальный loopback DNS-прокси (127.0.0.1:5353 UDP/TCP)"},
			{ID: "warp_byo", Name: "Резерв WARP (CPS / MASQUE) и BYO-шлюз", Status: StatusSupported, Detail: "Работает полностью в userspace (WireGuard/MASQUE + опциональный BYO-шлюз)"},
			{ID: "telegram_proxy", Name: "Прокси Telegram (MTProto / WSS / uTLS)", Status: StatusSupported, Detail: "Полный паритет с Windows"},
			{ID: "game_proxy", Name: "Игровой прокси (per-process TCP/UDP)", Status: StatusUnsupported, Detail: "Требует NetworkExtension (NETransparentProxyProvider), запланирован отдельным этапом"},
			{ID: "auto_update", Name: "Автообновления на macOS", Status: StatusPlanned, Detail: "Включится после получения Developer ID, нотаризации Apple и подписи .app"},
		}
	default:
		return []Feature{
			{ID: "dpi_desync", Name: "Пакетный DPI-десинк", Status: StatusUnsupported, Detail: "Пакетный перехват поддержан на Windows и macOS"},
			{ID: "dns_shield", Name: "Единый DNS-щит и локальный DNS-прокси", Status: StatusSupported, Detail: "DoH/DoT в userspace и loopback DNS-прокси"},
			{ID: "telegram_proxy", Name: "Прокси Telegram (MTProto / WSS / uTLS)", Status: StatusSupported, Detail: "Работает в userspace"},
		}
	}
}
