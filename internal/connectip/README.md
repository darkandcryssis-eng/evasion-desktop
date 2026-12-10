# connectip

Копия клиента CONNECT-IP (RFC 9484) из форка
[Diniboy1123/connect-ip-go](https://github.com/Diniboy1123/connect-ip-go)
(коммит `66cba32d7d33`, лицензия MIT в `LICENSE`, автор оригинала Marten
Seemann). Форк понимает нестандартный CONNECT-IP Cloudflare WARP.

Отличия от оригинала:
- разбор капсул через `http3.NewCapsuleParser` (quic-go v0.65 убрал `http3.ParseCapsule`);
- `HTTPStream()` в `proxy.go` возвращает ошибку (новый API quic-go);
- нет `client_h2.go` (CONNECT-IP поверх HTTP/2 Evasion не использует).
