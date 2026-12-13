package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const adminCookie = "__Secure-EvasionAdmin"
const adminLoginCookie = "__Secure-EvasionAdminLogin"
const adminConfirmWindow = time.Minute

type adminSessions struct {
	mu           sync.Mutex
	login        string
	loginUntil   time.Time
	confirm      string
	confirmUntil time.Time
	sessions     map[string]time.Time
}

func (a *adminSessions) loginLink(now time.Time, origin string) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.login, a.loginUntil = tokenHash(token), now.Add(5*time.Minute)
	a.confirm = ""
	return origin + "/admin/login?token=" + url.QueryEscape(token), nil
}

func (a *adminSessions) exchange(code string, now time.Time) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !randomCode.MatchString(code) || a.login != tokenHash(code) || !now.Before(a.loginUntil) {
		return "", nil
	}
	confirmation, err := randomToken()
	if err != nil {
		return "", err
	}
	a.login = ""
	a.confirm, a.confirmUntil = tokenHash(confirmation), minTime(a.loginUntil, now.Add(adminConfirmWindow))
	return confirmation, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (a *adminSessions) redeem(confirmation string, now time.Time) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !randomCode.MatchString(confirmation) || a.confirm != tokenHash(confirmation) || !now.Before(a.confirmUntil) {
		return "", nil
	}
	session, err := randomToken()
	if err != nil {
		return "", err
	}
	a.confirm = ""
	a.sessions = map[string]time.Time{tokenHash(session): now.Add(12 * time.Hour)}
	return session, nil
}

func (a *adminSessions) authorized(req *http.Request, now time.Time) bool {
	c, err := req.Cookie(adminCookie)
	if err != nil || !randomCode.MatchString(c.Value) {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return now.Before(a.sessions[tokenHash(c.Value)])
}

func (r *relay) adminRoutes(mux *http.ServeMux) {
	protect := func(f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			if r.owner == 0 || r.publicURL == "" {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
			f(w, req)
		}
	}
	mux.HandleFunc("GET /admin", protect(r.showAdmin))
	mux.HandleFunc("GET /admin/login", protect(r.adminLogin))
	mux.HandleFunc("POST /admin/login", protect(r.checkOrigin(r.adminLogin, true)))
	mux.HandleFunc("POST /admin/logout", protect(r.checkOrigin(r.adminLogout, true)))
	mux.HandleFunc("GET /admin/report/{id}", protect(r.adminReport))
}

var adminTemplate = template.Must(template.New("admin").Parse(`<!doctype html>
<html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Отчёты Evasion</title>
<style>
body{font:15px system-ui,sans-serif;margin:2rem;color:#20242a;background:#f5f7fa}
main{max-width:1300px;margin:auto}h1{margin:0 0 1rem}a{color:#1753ad}
form{display:flex;align-items:end;flex-wrap:wrap;gap:.6rem;margin:1rem 0}
label{display:grid;gap:.2rem}input,button{padding:.45rem;font:inherit}button{cursor:pointer}
.table{overflow:auto}table{border-collapse:collapse;background:#fff;width:100%}td,th{text-align:left;padding:.5rem;border-bottom:1px solid #d9dee6}
</style>
<main><h1>Отчёты Evasion</h1>
{{if .Confirm}}
<form method="post" action="/admin/login"><button>Войти</button></form>
{{else if .Bot}}
<p>Чтобы получить одноразовую ссылку для входа, отправьте команду <code>/admin</code> боту <a href="https://t.me/{{.Bot}}">@{{.Bot}}</a>.</p>
{{else if not .Authorized}}
<p>Отправьте команду <code>/admin</code> боту отчётов в Telegram, чтобы получить ссылку для входа.</p>
{{else}}
<form method="post" action="/admin/logout"><button>Выйти</button></form>
{{with .Activity}}<section aria-label="Активные установки">
<p><strong>Онлайн сейчас:</strong> {{.Online}} · <strong>За день:</strong> {{.Day}} · <strong>За неделю:</strong> {{.Week}}</p>
<p>Уникальные установки Evasion, которые связались с сервером за последние 10 минут, 24 часа или 7 дней. Данные обновляются при открытии страницы.</p>
</section>{{else}}<p>Статистика активности недоступна.</p>{{end}}
<form action="/admin">
{{if .Back}}<input type="hidden" name="group_service" value="{{.GroupService}}">{{end}}
{{if .ListQuery}}<input type="hidden" name="list" value="{{.ListQuery}}">{{end}}
{{range .Filters}}<label>{{.Label}} <input name="{{.Key}}" value="{{.Value}}" maxlength="100"></label>{{end}}
<button>Фильтровать</button> <a href="/admin">Сбросить</a>
</form>
{{if .Counts}}<section aria-label="Затронутые установки"><p><strong>Установок по сервисам:</strong>{{range .Counts}} {{.Service}} — {{.Installs}};{{end}}</p></section>{{end}}
{{if .Back}}<p><a href="{{.Back}}">← К группам</a></p>{{end}}
<div class="table"><table><thead><tr><th>Время UTC</th><th>Тип</th><th>Сервис</th><th>Описание</th><th>Версия</th><th>Провайдер</th><th>Город / страна</th><th>Пользователь</th><th>Установка</th><th>Журнал{{if not .Back}} / отчёты{{end}}</th></tr></thead><tbody>
{{range .Reports}}<tr><td>{{.Time}}</td><td>{{.Kind}}</td><td>{{.Service}}</td><td>{{.Summary}}</td><td>{{.Version}}</td><td>{{.Provider}}</td><td>{{.City}} {{.Country}}</td>
<td>{{if .User.ID}}<a href="/admin?user={{.User.ID}}">{{.User.Label}}</a>{{else}}—{{end}}</td><td><a href="/admin?install={{.Install}}"><code>{{.Install}}</code></a></td>
<td><a href="/admin/report/{{.ID}}">Скачать</a>{{if .Drill}}<br><a href="{{.Drill}}">Отчётов: {{.Count}}</a><br>Первый: {{.First}}<br>Последний: {{.Last}}{{end}}</td></tr>{{else}}<tr><td colspan="10">Нет отчётов</td></tr>{{end}}
</tbody></table></div>
{{if .Next}}<p><a href="{{.Next}}">Старые отчёты →</a></p>{{end}}
{{end}}</main></html>`))

type adminFilter struct{ Key, Label, Value string }
type adminRow struct {
	ID                                                                      int64
	Time, Kind, Service, Summary, Version, Provider, City, Country, Install string
	Drill, First, Last                                                      string
	Count                                                                   int
	User                                                                    struct {
		ID    int64
		Label string
	}
}
type adminServiceCount struct {
	Service  string
	Installs int
}
type adminView struct {
	Bot, Next    string
	Back         string
	GroupService string
	ListQuery    string
	Confirm      bool
	Authorized   bool
	Activity     *activityCounts
	Filters      []adminFilter
	Reports      []adminRow
	Counts       []adminServiceCount
}

func renderAdmin(w http.ResponseWriter, view adminView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "same-origin")
	_ = adminTemplate.Execute(w, view)
}

func (r *relay) adminLogin(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet {
		if req.URL.Query().Has("token") {
			if !r.loginLimiter.allow(r.clientIP(req), r.now()) {
				retryLater(w, r.loginLimiter.window, "rate limited")
				return
			}
			confirmation, err := r.admin.exchange(req.URL.Query().Get("token"), r.now())
			if err != nil {
				http.Error(w, "Вход недоступен", http.StatusInternalServerError)
				return
			}
			if confirmation == "" {
				http.Redirect(w, req, "/admin", http.StatusSeeOther)
				return
			}
			setAdminConfirmCookie(w, confirmation, int(adminConfirmWindow/time.Second))
			http.Redirect(w, req, "/admin/login", http.StatusSeeOther)
			return
		}
		if c, err := req.Cookie(adminLoginCookie); err != nil || !randomCode.MatchString(c.Value) {
			http.Redirect(w, req, "/admin", http.StatusSeeOther)
			return
		}
		renderAdmin(w, adminView{Confirm: true})
		return
	}
	if !r.loginLimiter.allow(r.clientIP(req), r.now()) {
		retryLater(w, r.loginLimiter.window, "rate limited")
		return
	}
	if !emptyRequestBody(w, req) {
		return
	}
	c, _ := req.Cookie(adminLoginCookie)
	var confirmation string
	if c != nil {
		confirmation = c.Value
	}
	session, err := r.admin.redeem(confirmation, r.now())
	setAdminConfirmCookie(w, "", -1)
	if err != nil {
		http.Error(w, "Вход недоступен", http.StatusInternalServerError)
		return
	}
	if session == "" {
		http.Error(w, "Ссылка недействительна. Запросите новую в Telegram.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: session, Path: "/admin", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 60 * 60})
	http.Redirect(w, req, "/admin", http.StatusSeeOther)
}

func setAdminConfirmCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: adminLoginCookie, Value: value, Path: "/admin/login", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func (r *relay) adminLogout(w http.ResponseWriter, req *http.Request) {
	if !emptyRequestBody(w, req) {
		return
	}
	if c, err := req.Cookie(adminCookie); err == nil {
		r.admin.mu.Lock()
		delete(r.admin.sessions, tokenHash(c.Value))
		r.admin.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Path: "/admin", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, req, "/admin", http.StatusSeeOther)
}

func (r *relay) showAdmin(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	if !r.admin.authorized(req, now) {
		renderAdmin(w, adminView{Bot: r.botName})
		return
	}
	view := adminView{Authorized: true}
	if activity, err := r.heartbeatCounts(req.Context(), now); err == nil {
		view.Activity = &activity
	}
	p := req.URL.Query()
	var serviceFilter string
	where := []string{"received >= ?"}
	args := []any{now.Add(-reportRetention).Unix()}
	for _, filter := range []struct{ key, label, clause string }{
		{"version", "Версия", "version = ?"},
		{"since", "Начиная с версии", ""},
		{"isp", "Провайдер", ""},
		{"city", "Город", "instr(city, ?) > 0"},
		{"kind", "Тип (код)", "kind = ?"},
		{"user", "Telegram (@имя, имя или ID)", ""},
		{"service", "Сервис", "instr(lower(service), lower(?)) > 0"},
		{"install", "Установка", "install = ?"},
	} {
		v := truncateRunes(strings.TrimSpace(p.Get(filter.key)), 100)
		view.Filters = append(view.Filters, adminFilter{filter.key, filter.label, v})
		if v == "" {
			continue
		}
		switch filter.key {
		case "service":
			serviceFilter = v
			where = append(where, filter.clause)
			args = append(args, v)
		case "since":
			var major, minor, patch int
			if n, _ := fmt.Sscanf(v, "%d.%d.%d", &major, &minor, &patch); n != 3 || !versionRe.MatchString(v) {
				http.Error(w, "Введите версию в формате 0.1.68", http.StatusBadRequest)
				return
			}
			where = append(where, "(major, minor, patch) >= (?, ?, ?) AND version <> 'dev'")
			args = append(args, major, minor, patch)
		case "user":
			v = strings.TrimPrefix(v, "@")
			where = append(where, "(CAST(NULLIF(telegram_id, 0) AS TEXT) = ? OR username = ? COLLATE NOCASE OR instr(name, ?) > 0)")
			args = append(args, v, v, v)
		case "isp":
			where = append(where, "(instr(isp, ?) > 0 OR 'AS' || asn = upper(?))")
			args = append(args, v, v)
		default:
			where = append(where, filter.clause)
			args = append(args, v)
		}
	}
	const columns = "id, received, kind, service, summary, version, asn, isp, city, country, telegram_id, username, name, install"
	prefix := `WITH RECURSIVE filtered AS (SELECT ` + columns + ` FROM reports WHERE ` + strings.Join(where, " AND ") + `),
		seed AS (SELECT id, service || ',' AS rest FROM filtered),
		parts(id, item, rest) AS (
			SELECT id, trim(substr(rest, 1, instr(rest, ',')-1)), substr(rest, instr(rest, ',')+1) FROM seed
			UNION ALL
			SELECT id, trim(substr(rest, 1, instr(rest, ',')-1)), substr(rest, instr(rest, ',')+1) FROM parts WHERE rest <> ''
		),
		members AS (
			SELECT f.id, f.received, f.kind, p.item AS service, f.summary, f.version, f.asn, f.isp,
				f.city, f.country, f.telegram_id, f.username, f.name, f.install
			FROM filtered f JOIN parts p ON p.id = f.id`
	if serviceFilter != "" && !strings.Contains(serviceFilter, ",") {
		prefix += " WHERE instr(lower(p.item), lower(?)) > 0"
		args = append(args, serviceFilter)
	}
	prefix += ")"
	drill := p.Has("group_service")
	listParams := p
	if drill {
		listParams, _ = url.ParseQuery(p.Get("list"))
	}
	list := make(url.Values)
	for _, filter := range view.Filters {
		if v := strings.TrimSpace(listParams.Get(filter.Key)); v != "" {
			list.Set(filter.Key, truncateRunes(v, 100))
		}
	}
	for _, key := range []string{"before", "before_service"} {
		if listParams.Has(key) {
			list.Set(key, truncateRunes(listParams.Get(key), 100))
		}
	}
	listQuery := list.Encode()
	var query string
	if drill {
		view.ListQuery = listQuery
		view.Back = (&url.URL{Path: "/admin", RawQuery: listQuery}).String()
		query = prefix + ` SELECT ` + columns + `, 1, received, received FROM members WHERE service = ?`
		view.GroupService = truncateRunes(p.Get("group_service"), 100)
		args = append(args, view.GroupService)
	} else {
		var err error
		view.Counts, err = r.adminAffectedInstalls(req, prefix, args)
		if err != nil {
			http.Error(w, "Отчёты недоступны", http.StatusInternalServerError)
			return
		}
		query = prefix + `, ranked AS (SELECT *,
			row_number() OVER (PARTITION BY install, kind, service ORDER BY id DESC) AS position,
			count(*) OVER grouped AS report_count, min(received) OVER grouped AS first_seen,
			max(received) OVER grouped AS last_seen
			FROM members WINDOW grouped AS (PARTITION BY install, kind, service))
			SELECT ` + columns + `, report_count, first_seen, last_seen FROM ranked WHERE position = 1`
	}
	if before, err := strconv.ParseInt(p.Get("before"), 10, 64); err == nil && before > 0 {
		if p.Has("before_service") {
			query += " AND (id < ? OR (id = ? AND service > ?))"
			args = append(args, before, before, truncateRunes(p.Get("before_service"), 100))
		} else {
			query += " AND id < ?"
			args = append(args, before)
		}
	}
	rows, err := r.db.QueryContext(req.Context(), query+" ORDER BY id DESC, service LIMIT 101", args...)
	if err != nil {
		http.Error(w, "Отчёты недоступны", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	for rows.Next() {
		if len(view.Reports) == 100 {
			p.Set("before", strconv.FormatInt(view.Reports[99].ID, 10))
			p.Set("before_service", view.Reports[99].Service)
			view.Next = "/admin?" + p.Encode()
			break
		}
		var row adminRow
		var received, first, last int64
		var geo location
		var who telegramUser
		if err := rows.Scan(&row.ID, &received, &row.Kind, &row.Service, &row.Summary, &row.Version,
			&geo.ASN, &geo.ISP, &row.City, &row.Country, &who.ID, &who.Username, &who.Name, &row.Install, &row.Count, &first, &last); err != nil {
			http.Error(w, "Отчёты недоступны", http.StatusInternalServerError)
			return
		}
		row.Time = adminTime(received)
		if !drill {
			detail := req.URL.Query()
			detail.Del("before")
			detail.Del("before_service")
			detail.Del("list")
			if listQuery != "" {
				detail.Set("list", listQuery)
			}
			detail.Set("install", row.Install)
			detail.Set("kind", row.Kind)
			detail.Set("group_service", row.Service)
			row.Drill = "/admin?" + detail.Encode()
			row.First, row.Last = adminTime(first), adminTime(last)
		}
		row.Kind = kinds[row.Kind]
		row.Provider = geo.provider()
		row.User.ID, row.User.Label = who.ID, who.label()
		view.Reports = append(view.Reports, row)
	}
	if rows.Err() != nil {
		http.Error(w, "Отчёты недоступны", http.StatusInternalServerError)
		return
	}
	renderAdmin(w, view)
}

func adminTime(stamp int64) string {
	return time.Unix(stamp, 0).UTC().Format("2006-01-02 15:04")
}

func (r *relay) adminAffectedInstalls(req *http.Request, prefix string, args []any) ([]adminServiceCount, error) {
	rows, err := r.db.QueryContext(req.Context(), prefix+
		` SELECT service, count(DISTINCT install) FROM members WHERE service <> '' GROUP BY service ORDER BY service`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []adminServiceCount
	for rows.Next() {
		var count adminServiceCount
		if err := rows.Scan(&count.Service, &count.Installs); err != nil {
			return nil, err
		}
		out = append(out, count)
	}
	return out, rows.Err()
}

func (r *relay) adminReport(w http.ResponseWriter, req *http.Request) {
	if !r.admin.authorized(req, r.now()) {
		http.NotFound(w, req)
		return
	}
	id, err := strconv.ParseInt(req.PathValue("id"), 10, 64)
	var data []byte
	var fp string
	if err != nil || r.db.QueryRowContext(req.Context(), "SELECT fingerprint, payload FROM reports WHERE id=? AND received>=?",
		id, r.now().Add(-reportRetention).Unix()).Scan(&fp, &data) != nil {
		http.NotFound(w, req)
		return
	}
	rep, err := unpackReport(data)
	if err != nil {
		http.Error(w, "Отчёт недоступен", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=evasion-report-%d.md", id))
	_, _ = w.Write(reportFile(&rep, fp))
}
