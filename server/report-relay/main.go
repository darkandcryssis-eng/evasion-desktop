// report-relay принимает отчёты об ошибках от Evasion и доставляет их
// разработчику: в Telegram (файл отчёта с журналом — его удобно отдать
// нейросети) и, если настроено, задачей в приватный репозиторий GitHub.
// Токены живут только здесь: у приложения их нет, поэтому украсть из
// Evasion.exe нечего, а через этот сервис можно только добавить отчёт.
//
// Настройка — переменными окружения (см. README.md):
//
//	TELEGRAM_BOT_TOKEN  токен бота от @BotFather
//	TELEGRAM_CHAT_ID    явно заданный чат, куда слать отчёты
//	TELEGRAM_OWNER_ID   явный ID владельца для панели и ответов в Telegram
//	GITHUB_TOKEN        необязательно: fine-grained токен, Issues: Read and write
//	GITHUB_REPO         необязательно: owner/name приватного репозитория
//	LISTEN              адрес, по умолчанию 127.0.0.1:8087
//	STATE_DIR           каталог для SQLite, по умолчанию текущий
//	TRUST_PROXY         1 — брать адрес клиента из X-Real-IP (только с 127.0.0.1)
//
// `report-relay test` отправляет пробное сообщение в Telegram и выходит.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) == 4 && os.Args[1] == "verify-geoip" {
		if err := verifyGeoIP(os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
		return
	}
	client := &http.Client{Timeout: 30 * time.Second}
	tg := &telegram{token: os.Getenv("TELEGRAM_BOT_TOKEN"), chat: os.Getenv("TELEGRAM_CHAT_ID"), client: client}
	var gh *github
	if token, repo := os.Getenv("GITHUB_TOKEN"), os.Getenv("GITHUB_REPO"); token != "" || repo != "" {
		if token == "" || !regexp.MustCompile(`^[\w.-]+/[\w.-]+$`).MatchString(repo) {
			log.Fatal("для GitHub нужны оба: GITHUB_TOKEN и GITHUB_REPO=owner/name")
		}
		gh = &github{base: "https://api.github.com", repo: repo, token: token, client: client}
	}
	if !tg.enabled() && gh == nil {
		log.Fatal("некуда доставлять отчёты: задайте TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID (и/или GITHUB_TOKEN и GITHUB_REPO)")
	}
	if len(os.Args) > 1 && os.Args[1] == "test" {
		if !tg.enabled() {
			log.Fatal("Telegram не настроен")
		}
		if err := tg.sendMessage(context.Background(), "✅ <b>Evasion report-relay подключён</b>\nСюда будут приходить отчёты о сбоях."); err != nil {
			log.Fatal(err)
		}
		log.Print("пробное сообщение отправлено")
		return
	}
	listen := envOr("LISTEN", "127.0.0.1:8087")
	stateDir := envOr("STATE_DIR", ".")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		log.Fatal(err)
	}
	r, err := newRelay(gh, tg, stateDir, os.Getenv("TRUST_PROXY") == "1")
	if err != nil {
		log.Fatal(err)
	}
	defer r.db.Close()
	asn, city := os.Getenv("GEOIP_ASN_DB"), os.Getenv("GEOIP_CITY_DB")
	if asn != "" && city != "" {
		geo, err := openGeo(asn, city)
		if err != nil {
			log.Printf("GeoIP отключён: %v", err)
		} else {
			defer geo.close()
			r.geo = geo.lookup
		}
	}
	if err := r.configureTelegram(os.Getenv("TELEGRAM_BOT_USERNAME"), os.Getenv("TELEGRAM_OWNER_ID"), os.Getenv("REPORT_PUBLIC_URL")); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           r.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go r.maintain(ctx)
	if r.botName != "" || r.publicURL != "" {
		go r.pollTelegram(ctx)
	}
	log.Printf("report-relay слушает %s (telegram: %t, github: %t)", listen, tg.enabled(), gh != nil)
	if err := serveUntilCancelled(ctx, srv, srv.ListenAndServe); err != nil {
		log.Fatal(err)
	}
}

func serveUntilCancelled(ctx context.Context, srv *http.Server, serve func() error) error {
	errc := make(chan error, 1)
	go func() { errc <- serve() }()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(shut)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
