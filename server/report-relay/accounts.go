package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	linkWindow      = 10 * time.Minute
	signatureWindow = 5 * time.Minute
)

var (
	errReportAuth = errors.New("invalid signature")
	botUsername   = regexp.MustCompile(`^[A-Za-z0-9_]{5,32}$`)
	randomCode    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

type telegramUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	First    string `json:"first_name"`
	Last     string `json:"last_name"`
	Name     string `json:"-"`
}

func (u telegramUser) label() string {
	if u.Username != "" {
		return "@" + u.Username
	}
	return u.Name
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func tokenHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (r *relay) configureTelegram(bot, owner, public string) error {
	if !r.tg.enabled() {
		return nil
	}
	if bot != "" && !botUsername.MatchString(bot) {
		return errors.New("invalid TELEGRAM_BOT_USERNAME")
	}
	if owner != "" {
		id, err := strconv.ParseInt(owner, 10, 64)
		if err != nil || id <= 0 {
			return errors.New("TELEGRAM_OWNER_ID must be a positive Telegram user ID")
		}
		r.owner = id
	}
	if public != "" {
		u, err := url.Parse(public)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("REPORT_PUBLIC_URL must be an HTTPS origin")
		}
		r.publicURL = strings.TrimSuffix(u.String(), "/")
	}
	r.botName = bot
	return nil
}

func accountJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (r *relay) startLink(w http.ResponseWriter, req *http.Request) {
	if r.botName == "" {
		http.NotFound(w, req)
		return
	}
	if !r.linkLimiter.allow(r.clientIP(req), r.now()) {
		retryLater(w, r.linkLimiter.window, "rate limited")
		return
	}
	var in struct{ Install string }
	body, ok := readRequestBody(w, req, 512)
	if !ok {
		return
	}
	if json.Unmarshal(body, &in) != nil || !installRe.MatchString(in.Install) {
		reply(w, http.StatusBadRequest, "invalid install")
		return
	}
	code, err := randomToken()
	claim, other := randomToken()
	if err != nil || other != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	_, err = r.db.ExecContext(req.Context(), "INSERT INTO telegram_pending (code, claim, install, expires) VALUES (?, ?, ?, ?)",
		tokenHash(code), tokenHash(claim), in.Install, r.now().Add(linkWindow).Unix())
	if err != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	accountJSON(w, http.StatusCreated, map[string]any{"url": "https://t.me/" + r.botName + "?start=" + code, "claim": claim})
}

func (r *relay) claimLink(w http.ResponseWriter, req *http.Request) {
	if !r.claimLimiter.allow(r.clientIP(req), r.now()) {
		retryLater(w, r.claimLimiter.window, "rate limited")
		return
	}
	if !emptyRequestBody(w, req) {
		return
	}
	claim := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if r.botName == "" || !randomCode.MatchString(claim) {
		reply(w, http.StatusNotFound, "unknown link")
		return
	}
	ctx := req.Context()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	defer tx.Rollback()
	var who telegramUser
	var install string
	key := tokenHash(claim)
	err = tx.QueryRowContext(ctx, `SELECT install, telegram_id, username, name FROM telegram_pending WHERE claim=? AND expires>?`,
		key, r.now().Unix()).Scan(&install, &who.ID, &who.Username, &who.Name)
	if errors.Is(err, sql.ErrNoRows) {
		reply(w, http.StatusNotFound, "unknown link")
		return
	}
	if err != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	if who.ID == 0 {
		accountJSON(w, http.StatusAccepted, map[string]bool{"pending": true})
		return
	}
	secret, err := randomToken()
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO telegram_links VALUES (?, ?, ?, ?, ?, ?)",
			tokenHash(secret), secret, install, who.ID, who.Username, who.Name)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, "DELETE FROM telegram_pending WHERE claim=?", key)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	accountJSON(w, http.StatusOK, map[string]string{"token": secret, "name": who.label()})
}

func (r *relay) unlink(w http.ResponseWriter, req *http.Request) {
	if !r.unlinkLimiter.allow(r.clientIP(req), r.now()) {
		retryLater(w, r.unlinkLimiter.window, "rate limited")
		return
	}
	if !emptyRequestBody(w, req) {
		return
	}
	secret := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !randomCode.MatchString(secret) {
		reply(w, http.StatusUnauthorized, "invalid token")
		return
	}
	if _, err := r.db.ExecContext(req.Context(), "DELETE FROM telegram_links WHERE id=?", tokenHash(secret)); err != nil {
		reply(w, http.StatusInternalServerError, "unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseReportSignature(auth string, now time.Time) (linkID, timestamp string, mac []byte, err error) {
	parts := strings.Split(auth, ":")
	if len(parts) != 3 || len(parts[0]) != 64 || len(parts[2]) != 64 {
		return "", "", nil, errReportAuth
	}
	stamp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || stamp < now.Add(-signatureWindow).Unix() || stamp > now.Add(signatureWindow).Unix() {
		return "", "", nil, errReportAuth
	}
	got, err := hex.DecodeString(parts[2])
	if err != nil {
		return "", "", nil, errReportAuth
	}
	return parts[0], parts[1], got, nil
}

func (r *relay) knownReportKey(ctx context.Context, linkID string) (bool, error) {
	var present bool
	err := r.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM telegram_links WHERE id=?)", linkID).Scan(&present)
	return present, err
}

func (r *relay) authenticateReport(ctx context.Context, rep *Report, payload []byte, auth string) error {
	linkID, timestamp, got, err := parseReportSignature(auth, r.now())
	if err != nil {
		return err
	}
	var secret string
	err = r.db.QueryRowContext(ctx, "SELECT secret, telegram_id, username, name FROM telegram_links WHERE id=? AND install=?",
		linkID, rep.Install).Scan(&secret, &rep.sender.ID, &rep.sender.Username, &rep.sender.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return errReportAuth
	}
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintln(mac, timestamp)
	_, _ = mac.Write(payload)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return errReportAuth
	}
	rep.linkID, rep.signature = linkID, hex.EncodeToString(got)
	return nil
}

type telegramUpdate struct {
	ID      int64 `json:"update_id"`
	Message struct {
		From telegramUser `json:"from"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		ID    int64  `json:"message_id"`
		Text  string `json:"text"`
		Reply struct {
			ID int64 `json:"message_id"`
		} `json:"reply_to_message"`
	} `json:"message"`
}

func (r *relay) pollTelegram(ctx context.Context) {
	var offset int64
	for ctx.Err() == nil {
		var updates []telegramUpdate
		err := r.tg.jsonCall(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": 20, "limit": 10, "allowed_updates": []string{"message"}}, &updates)
		if err == nil {
			for _, update := range updates {
				if err = r.handleTelegram(ctx, update); err != nil {
					break
				}
				offset = update.ID + 1
			}
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("telegram updates: %v", err)
			timer := time.NewTimer(5 * time.Second)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
	}
}

func (r *relay) handleTelegram(ctx context.Context, update telegramUpdate) error {
	msg := update.Message
	chat := strconv.FormatInt(msg.Chat.ID, 10)
	private := msg.Chat.Type == "private" && msg.Chat.ID == msg.From.ID
	command, argument, _ := strings.Cut(strings.TrimSpace(msg.Text), " ")
	if private && msg.From.ID > 0 && command == "/start" && r.botName != "" && randomCode.MatchString(argument) {
		who := msg.From
		who.Name = truncateRunes(strings.TrimSpace(who.First+" "+who.Last), 80)
		if who.Name == "" {
			who.Name = "Telegram " + chat
		}
		res, err := r.db.ExecContext(ctx, `UPDATE telegram_pending SET telegram_id=?, username=?, name=?
			WHERE code=? AND expires>? AND (telegram_id=0 OR telegram_id=?)`,
			who.ID, who.Username, who.Name, tokenHash(argument), r.now().Unix(), who.ID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			r.notifyTelegram(ctx, chat, "Код недействителен или уже использован. Начните привязку в Evasion снова.")
		} else {
			r.notifyTelegram(ctx, chat, "Готово. Вернитесь в Evasion.")
		}
		return nil
	}
	if r.owner <= 0 || msg.From.ID != r.owner {
		return nil
	}
	if private && command == "/admin" && r.publicURL != "" {
		link, err := r.admin.loginLink(r.now(), r.publicURL)
		if err != nil {
			return err
		}
		r.notifyTelegram(ctx, chat, `<a href="`+html.EscapeString(link)+`">Войти в панель отчётов Evasion</a> (ссылка действует 5 минут)`)
		return nil
	}
	if chat == r.tg.chat && msg.Reply.ID > 0 && msg.Text != "" {
		var recipient int64
		err := r.db.QueryRowContext(ctx, `SELECT telegram_links.telegram_id FROM reports JOIN telegram_links
			ON telegram_links.id=reports.link_id WHERE message_chat_id=? AND message_id=? AND received>=?`,
			msg.Chat.ID, msg.Reply.ID, r.now().Add(-reportRetention).Unix()).Scan(&recipient)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		r.notifyTelegram(ctx, strconv.FormatInt(recipient, 10), "Ответ разработчика Evasion:\n"+html.EscapeString(truncateRunes(msg.Text, 4000)))
	}
	return nil
}

func (r *relay) notifyTelegram(ctx context.Context, chat, text string) {
	if err := r.tg.sendTo(ctx, chat, text); err != nil && ctx.Err() == nil {
		log.Printf("telegram message delivery: %v", err)
	}
}

func (r *relay) deliverReport(ctx context.Context, rep *Report, fp string, e *entry, link, filename string) error {
	caption, body := tgCaption(rep, fp, e, link), reportFile(rep, fp)
	if rep.sender.ID == 0 {
		return r.tg.sendDocument(ctx, caption, filename, body)
	}
	var sent struct {
		ID   int64 `json:"message_id"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	}
	if err := r.tg.document(ctx, caption, filename, body, &sent); err != nil {
		return err
	}
	rep.telegramMessage = sent.ID
	rep.telegramChat = sent.Chat.ID
	return nil
}
