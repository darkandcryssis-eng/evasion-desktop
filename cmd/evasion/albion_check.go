package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fitting-1c/evasion/internal/albion"
)

// albionCheckCommand проверяет серверы входа Albion Online по регионам.
// Запускать при выключенном обходе: иначе видно не сеть провайдера, а обход.
func albionCheckCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("albion-check", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	timeout := fs.Duration("timeout", 2*time.Second, "ожидание одного ответа сервера")
	pings := fs.Int("pings", 8, "пингов после рукопожатия")
	if err := fs.Parse(args); err != nil {
		return err
	}
	results := albion.Check(ctx, albion.Regions(), albion.Options{Timeout: *timeout, Pings: *pings})
	if err := ctx.Err(); err != nil {
		return errors.New("проверка прервана, результаты неполные")
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(struct {
			At      string          `json:"at"`
			Regions []albion.Result `json:"regions"`
		}{time.Now().UTC().Format(time.RFC3339), results})
	}
	printAlbionCheck(os.Stdout, results)
	return nil
}

func printAlbionCheck(w io.Writer, results []albion.Result) {
	for _, r := range results {
		udp := "нет ответа"
		if r.UDP.Handshake {
			udp = fmt.Sprintf("ответ за %d мс, пинги %d/%d", r.UDP.RTTMillis, r.UDP.PingsAcked, r.UDP.PingsSent)
		} else if r.UDP.Error != "" {
			udp = r.UDP.Error
		}
		tcp := r.TCP.Error
		if r.TCP.Refused {
			tcp = "порт закрыт, адрес отвечает"
		}
		if r.TCP.Open {
			tcp = fmt.Sprintf("открыт, %d мс", r.TCP.RTTMillis)
		}
		dns := ""
		if r.DNSFailed {
			dns = " (DNS не ответил, взят запасной адрес)"
		} else if r.DNSChanged {
			dns = " (адрес отличается от известного)"
		}
		fmt.Fprintf(w, "%-9s %s%s\n", r.Region.Name, r.Addr, dns)
		fmt.Fprintf(w, "  UDP %d: %s\n", albion.LoginPort, udp)
		fmt.Fprintf(w, "  TCP %d: %s\n", albion.FallbackTCPPort, tcp)
		fmt.Fprintf(w, "  Итог: %s — %s\n\n", r.Verdict, r.Advice)
	}
}
