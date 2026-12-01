package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const reportRetention = 90 * 24 * time.Hour

const schema = `
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS report_groups (
	fingerprint TEXT PRIMARY KEY, last_seen INTEGER NOT NULL, state BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
	id INTEGER PRIMARY KEY, received INTEGER NOT NULL, day TEXT NOT NULL,
	fingerprint TEXT NOT NULL, kind TEXT NOT NULL, service TEXT NOT NULL,
	asn INTEGER NOT NULL, isp TEXT NOT NULL, city TEXT NOT NULL, country TEXT NOT NULL,
	version TEXT NOT NULL, major INTEGER NOT NULL, minor INTEGER NOT NULL, patch INTEGER NOT NULL,
	install TEXT NOT NULL, telegram_id INTEGER NOT NULL, username TEXT NOT NULL, name TEXT NOT NULL,
	summary TEXT NOT NULL, payload BLOB NOT NULL, digest INTEGER NOT NULL,
	message_id INTEGER NOT NULL, link_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_received ON reports(received);
CREATE INDEX IF NOT EXISTS reports_digest ON reports(digest, day);
CREATE TABLE IF NOT EXISTS digest_days (day TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS migrations (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS telegram_pending (
	code TEXT PRIMARY KEY, claim TEXT UNIQUE NOT NULL, install TEXT NOT NULL,
	expires INTEGER NOT NULL, telegram_id INTEGER NOT NULL DEFAULT 0,
	username TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS telegram_links (
	id TEXT PRIMARY KEY, secret TEXT NOT NULL, install TEXT NOT NULL, telegram_id INTEGER NOT NULL,
	username TEXT NOT NULL, name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_requests (
	signature TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, expires INTEGER NOT NULL
);
`

func openReports(dir string) (*sql.DB, error) {
	path := filepath.Join(dir, "reports.sqlite3")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err == nil {
		err = migrateReportChat(db)
	}
	if err == nil {
		err = importLegacy(db, filepath.Join(dir, "state.json"))
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func migrateReportChat(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var done int
	if err := tx.QueryRow("SELECT count(*) FROM migrations WHERE name = 'report-message-chat'").Scan(&done); err != nil || done != 0 {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE reports ADD COLUMN message_chat_id INTEGER NOT NULL DEFAULT 0;
		DROP INDEX IF EXISTS reports_message;
		CREATE INDEX reports_message_chat ON reports(message_chat_id, message_id) WHERE message_id > 0;
		INSERT INTO migrations VALUES ('report-message-chat');`); err != nil {
		return err
	}
	return tx.Commit()
}

func importLegacy(db *sql.DB, path string) error {
	var done int
	if err := db.QueryRow("SELECT count(*) FROM migrations WHERE name = 'state.json'").Scan(&done); err != nil || done != 0 {
		return err
	}
	var old map[string]*entry
	body, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(body, &old); err != nil {
			return fmt.Errorf("state.json повреждён: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for fp, e := range old {
		if e != nil {
			if err := saveGroup(context.Background(), tx, fp, e); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec("INSERT INTO migrations VALUES ('state.json')"); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *relay) group(ctx context.Context, fp string) (*entry, error) {
	var data []byte
	err := r.db.QueryRowContext(ctx, "SELECT state FROM report_groups WHERE fingerprint = ?", fp).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e entry
	return &e, json.Unmarshal(data, &e)
}

func saveGroup(ctx context.Context, tx *sql.Tx, fp string, e *entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO report_groups VALUES (?, ?, ?)
		ON CONFLICT(fingerprint) DO UPDATE SET last_seen=excluded.last_seen, state=excluded.state`,
		fp, e.LastSeen.Unix(), data)
	return err
}

func (r *relay) storeReport(ctx context.Context, rep *Report, fp string, e *entry, now time.Time, digest bool) error {
	var compressed bytes.Buffer
	zip := gzip.NewWriter(&compressed)
	if err := json.NewEncoder(zip).Encode(rep); err != nil {
		return err
	}
	if err := zip.Close(); err != nil {
		return err
	}
	var major, minor, patch int
	_, _ = fmt.Sscanf(rep.Version, "%d.%d.%d", &major, &minor, &patch)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	geo, who := rep.geo, rep.sender
	_, err = tx.ExecContext(ctx, `INSERT INTO reports (received, day, fingerprint, kind, service,
		asn, isp, city, country, version, major, minor, patch, install, telegram_id, username, name,
		summary, payload, digest, message_id, link_id, message_chat_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		now.Unix(), dayOf(now), fp, rep.Kind, rep.service(), geo.ASN, geo.ISP, geo.City, geo.Country,
		rep.Version, major, minor, patch, rep.Install, who.ID, who.Username, who.Name, rep.Summary,
		compressed.Bytes(), digest, rep.telegramMessage, rep.linkID, rep.telegramChat)
	if err != nil {
		return err
	}
	if e != nil {
		if err := saveGroup(ctx, tx, fp, e); err != nil {
			return err
		}
	}
	if rep.signature != "" {
		if _, err := tx.ExecContext(ctx, "INSERT INTO signed_requests VALUES (?, ?, ?)",
			rep.signature, fp, now.Add(2*signatureWindow).Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func unpackReport(data []byte) (Report, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Report{}, err
	}
	defer reader.Close()
	var rep Report
	err = json.NewDecoder(io.LimitReader(reader, 4*maxBody)).Decode(&rep)
	return rep, err
}

func dayOf(now time.Time) string { return now.UTC().Format(time.DateOnly) }

func (r *relay) purge(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-reportRetention)
	for _, q := range []struct {
		statement string
		arg       any
	}{
		{"DELETE FROM reports WHERE received < ?", cutoff.Unix()},
		{"DELETE FROM report_groups WHERE last_seen < ?", cutoff.Unix()},
		{"DELETE FROM digest_days WHERE day < ?", dayOf(cutoff)},
		{"DELETE FROM signed_requests WHERE expires < ?", now.Unix()},
		{"DELETE FROM telegram_pending WHERE expires < ?", now.Unix()},
	} {
		if _, err := r.db.ExecContext(ctx, q.statement, q.arg); err != nil {
			return err
		}
	}
	return nil
}
