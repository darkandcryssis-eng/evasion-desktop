package main

import (
	"context"
	"fmt"
	"html"
	"log"
	"strings"
	"time"
)

func (r *relay) sendDigests(ctx context.Context, now time.Time) error {
	if !r.tg.enabled() {
		return nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT day, kind, service, asn, MAX(isp), COUNT(*),
		COUNT(DISTINCT install), GROUP_CONCAT(DISTINCT version)
		FROM reports WHERE digest=1 AND day < ? AND day >= ?
		AND day NOT IN (SELECT day FROM digest_days)
		GROUP BY day, fingerprint ORDER BY day, COUNT(*) DESC, fingerprint`,
		dayOf(now.Add(-time.Minute)), dayOf(now.Add(-reportRetention)))
	if err != nil {
		return err
	}
	type digest struct {
		day  string
		text strings.Builder
	}
	var days []*digest
	for rows.Next() {
		var day, kind, service, versions string
		var provider location
		var count, installs int
		if err := rows.Scan(&day, &kind, &service, &provider.ASN, &provider.ISP, &count, &installs, &versions); err != nil {
			rows.Close()
			return err
		}
		if len(days) == 0 || days[len(days)-1].day != day {
			days = append(days, &digest{day: day})
		}
		fmt.Fprintf(&days[len(days)-1].text, "\n• %s · %s · %s: ×%d · установок: %d · версии: %s",
			kinds[kind], orDash(service), orDash(provider.provider()), count, installs, versions)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range days {
		network, cancel := context.WithTimeout(ctx, deliveryTimeout)
		head := "🔁 Сводка повторов за " + d.day + " (UTC)"
		message := html.EscapeString(head + "\n" + d.text.String())
		if len(message) <= 4096 {
			err = r.tg.sendMessage(network, message)
		} else {
			err = r.tg.sendDocument(network, head, "evasion-digest-"+d.day+".txt", []byte(d.text.String()))
		}
		cancel()
		if err != nil {
			return err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO digest_days VALUES (?)", d.day); err != nil {
			return err
		}
	}
	return nil
}

func (r *relay) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		now := r.now()
		if err := r.purge(ctx, now); err != nil && ctx.Err() == nil {
			log.Printf("report retention: %v", err)
		}
		if err := r.sendDigests(ctx, now); err != nil && ctx.Err() == nil {
			log.Printf("report digest: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
