// Package winutil — то немногое из оконных утилит F_ckCensor, что нужно ядру внутри
// Evasion: открыть ссылку и снять автозапуск отдельной копии F_ckCensor.
package winutil

// SetAutostart в Evasion умеет только выключать: убирает запись автозапуска
// отдельной программы F_ckCensor, чтобы она не стартовала рядом с Evasion.
// Включение — no-op: вместе с системой запускается сам Evasion.
func SetAutostart(on bool) error {
	if on {
		return nil
	}
	return removeAutostart()
}

// OpenLink открывает ссылку (в том числе yandexmusic://) системным обработчиком.
func OpenLink(url string) error { return openLink(url) }
