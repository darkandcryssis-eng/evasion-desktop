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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const reportRetention = 90 * 24 * time.Hour
const maxStoredReports = 50000
const maxStoredBytes = 256 << 20

const schema = `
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
CREATE INDEX IF NOT EXISTS reports_eviction ON reports((link_id <> ''), received);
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
CREATE TABLE IF NOT EXISTS heartbeats (
	install_hash BLOB PRIMARY KEY NOT NULL, last_seen INTEGER NOT NULL, version TEXT NOT NULL, os TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS heartbeats_last_seen ON heartbeats(last_seen);
CREATE TABLE IF NOT EXISTS report_events (
	event_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, received INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS report_events_received ON report_events(received);
CREATE TABLE IF NOT EXISTS asn_strategy_hints (
	asn INTEGER NOT NULL,
	region TEXT NOT NULL,
	service TEXT NOT NULL,
	strategy TEXT NOT NULL,
	ok_count INTEGER NOT NULL DEFAULT 0,
	fail_count INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (asn, region, service, strategy)
);
CREATE INDEX IF NOT EXISTS asn_hints_lookup ON asn_strategy_hints(asn, region, service);
`

func openReports(dir string) (*sql.DB, error) {
	path, err := filepath.Abs(filepath.Join(dir, "reports.sqlite3"))
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	slash := filepath.ToSlash(path)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	uri := url.URL{Scheme: "file", Path: slash}
	options := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "secure_delete(ON)"}}
	uri.RawQuery = options.Encode()
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err == nil {
		err = migrateReportChat(db)
	}
	if err == nil {
		err = migrateReportBudget(db)
	}
	if err == nil {
		err = migrateSignedDelivery(db)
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

func migrateSignedDelivery(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var done int
	if err := tx.QueryRow("SELECT count(*) FROM migrations WHERE name='signed-delivery'").Scan(&done); err != nil || done != 0 {
		return err
	}
	if _, err := tx.Exec(`
		ALTER TABLE signed_requests ADD COLUMN delivered INTEGER NOT NULL DEFAULT 1;
		ALTER TABLE signed_requests ADD COLUMN report_id INTEGER NOT NULL DEFAULT 0;
		CREATE INDEX signed_requests_report ON signed_requests(report_id) WHERE report_id > 0;
		CREATE TRIGGER unlink_signed_report AFTER DELETE ON reports BEGIN
			UPDATE signed_requests SET report_id=0 WHERE report_id=OLD.id AND report_id > 0;
		END;
		INSERT INTO migrations VALUES ('signed-delivery');`); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateReportBudget(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var done int
	if err := tx.QueryRow("SELECT count(*) FROM migrations WHERE name = 'report-budget'").Scan(&done); err != nil || done != 0 {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE reports ADD COLUMN size_bytes INTEGER GENERATED ALWAYS AS (
			256 + length(payload) + length(CAST(fingerprint || kind || service || isp || city || country ||
				version || install || username || name || summary || link_id AS BLOB))
		) VIRTUAL;
		CREATE TABLE report_budget (id INTEGER PRIMARY KEY CHECK (id=1), rows INTEGER NOT NULL, bytes INTEGER NOT NULL);
		INSERT INTO report_budget SELECT 1, count(*), COALESCE(sum(size_bytes), 0) FROM reports;
		CREATE TRIGGER report_budget_insert AFTER INSERT ON reports BEGIN
			UPDATE report_budget SET rows=rows+1, bytes=bytes+NEW.size_bytes WHERE id=1;
		END;
		CREATE TRIGGER report_budget_delete AFTER DELETE ON reports BEGIN
			UPDATE report_budget SET rows=rows-1, bytes=bytes-OLD.size_bytes WHERE id=1;
		END;
		INSERT INTO migrations VALUES ('report-budget');`); err != nil {
		return err
	}
	if err := pruneReportBudget(context.Background(), tx, maxStoredReports, maxStoredBytes, 0); err != nil {
		return err
	}
	return tx.Commit()
}

func pruneReportBudget(ctx context.Context, tx *sql.Tx, maxRows, maxBytes int, keepID int64) error {
	for {
		var rows, bytes int
		if err := tx.QueryRowContext(ctx, "SELECT rows, bytes FROM report_budget WHERE id=1").Scan(&rows, &bytes); err != nil {
			return err
		}
		if rows <= maxRows && bytes <= maxBytes {
			return nil
		}
		result, err := tx.ExecContext(ctx, `WITH oldest AS (
			SELECT id, received, size_bytes, link_id <> '' AS signed FROM reports
			WHERE id <> ? ORDER BY signed, received, id LIMIT ?
		), running AS (
			SELECT id, row_number() OVER (ORDER BY signed, received, id) AS n,
				sum(size_bytes) OVER (ORDER BY signed, received, id ROWS UNBOUNDED PRECEDING) - size_bytes AS previous_bytes
			FROM oldest
		)
		DELETE FROM reports WHERE id IN (SELECT id FROM running WHERE n <= ? OR previous_bytes < ?)`,
			keepID, min(4096, max(128, rows-maxRows)), rows-maxRows, bytes-maxBytes)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return errors.New("report budget counters do not match reports")
		}
	}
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

type signedDelivery struct {
	fingerprint string
	reportID    int64
	delivered   bool
}

func (r *relay) signedDelivery(ctx context.Context, signature string) (signedDelivery, error) {
	var state signedDelivery
	err := r.db.QueryRowContext(ctx, "SELECT fingerprint, report_id, delivered FROM signed_requests WHERE signature=?",
		signature).Scan(&state.fingerprint, &state.reportID, &state.delivered)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return state, err
}

var errReportReplay = errors.New("signed request already stored")

func (r *relay) persistReport(ctx context.Context, rep *Report, fp string, now time.Time) (int64, error) {
	var compressed bytes.Buffer
	zip := gzip.NewWriter(&compressed)
	enc := json.NewEncoder(zip)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		return 0, err
	}
	if err := zip.Close(); err != nil {
		return 0, err
	}
	var major, minor, patch int
	_, _ = fmt.Sscanf(rep.Version, "%d.%d.%d", &major, &minor, &patch)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if rep.signature != "" {
		result, err := tx.ExecContext(ctx, `INSERT INTO signed_requests (signature, fingerprint, expires, delivered) VALUES (?, ?, ?, 0)
			ON CONFLICT(signature) DO UPDATE SET expires=excluded.expires
			WHERE signed_requests.delivered=0 AND signed_requests.report_id=0`, rep.signature, fp, now.Add(2*signatureWindow).Unix())
		if err != nil {
			return 0, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, errReportReplay
		}
	}
	geo, who := rep.geo, rep.sender
	result, err := tx.ExecContext(ctx, `INSERT INTO reports (received, day, fingerprint, kind, service,
		asn, isp, city, country, version, major, minor, patch, install, telegram_id, username, name,
		summary, payload, digest, message_id, link_id, message_chat_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		now.Unix(), dayOf(now), fp, rep.Kind, rep.service(), geo.ASN, geo.ISP, geo.City, geo.Country,
		rep.Version, major, minor, patch, rep.Install, who.ID, who.Username, who.Name, rep.Summary,
		compressed.Bytes(), false, 0, rep.linkID, 0)
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if rep.signature != "" {
		if _, err := tx.ExecContext(ctx, "UPDATE signed_requests SET report_id=? WHERE signature=?", id, rep.signature); err != nil {
			return 0, err
		}
	}
	if err := pruneReportBudget(ctx, tx, maxStoredReports, maxStoredBytes, id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (r *relay) finishReport(ctx context.Context, rep *Report, id int64, fp string, e *entry, digest bool) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if rep.signature != "" {
		err := tx.QueryRowContext(ctx, "UPDATE signed_requests SET delivered=1 WHERE signature=? RETURNING report_id", rep.signature).Scan(&id)
		if err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE reports SET digest=?, message_id=?, message_chat_id=? WHERE id=?`,
		digest, rep.telegramMessage, rep.telegramChat, id); err != nil {
		return err
	}
	if e != nil {
		if err := saveGroup(ctx, tx, fp, e); err != nil {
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
	rep.Report, _ = boundedDiagnostic(rep.Report, false)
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
		{"DELETE FROM heartbeats WHERE last_seen < ?", now.Add(-heartbeatRetention).Unix()},
	} {
		if _, err := r.db.ExecContext(ctx, q.statement, q.arg); err != nil {
			return err
		}
	}
	return nil
}
