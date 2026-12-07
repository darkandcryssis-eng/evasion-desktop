package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Report — конверт, который присылает Evasion. Контракт описан в
// ui/autoreport.go (autoReportPayload); поля здесь проверяются заново:
// сервер не доверяет клиенту, даже своему.
type Report struct {
	Schema   int             `json:"schema"`
	Kind     string          `json:"kind"`
	At       string          `json:"at"`
	Version  string          `json:"version"`
	Build    string          `json:"build"`
	Platform string          `json:"platform"`
	Install  string          `json:"install"`
	Summary  string          `json:"summary"`
	Stack    string          `json:"stack"`
	Logs     string          `json:"logs"`
	Report   json.RawMessage `json:"report"`

	geo               location
	sender            telegramUser
	linkID, signature string
	telegramMessage   int64
	telegramChat      int64
}

const (
	maxBody            = 256 << 10
	maxSummary         = 400
	maxStack           = 16 << 10
	maxDetails         = 200 << 10
	maxDiagnosticDepth = 32
	maxDiagnosticNodes = 8192
	maxLogs            = 64 << 10
	maxLogLine         = 600
)

var kinds = map[string]string{
	"app_crash":           "Падение приложения",
	"engine_crash":        "Падение движка",
	"engine_gave_up":      "Движок не поднимается",
	"engine_start_failed": "Не удалось запустить обход",
	"bypass_broken":       "Обход не помогает",
	"manual":              "Отчёт от пользователя",
}

var (
	versionRe  = regexp.MustCompile(`^(dev|\d{1,4}\.\d{1,4}\.\d{1,6}(-audit-[0-9a-f]{7,12})?)$`)
	buildRe    = regexp.MustCompile(`^([0-9a-f]{12}|[0-9a-f]{40})?$`)
	platformRe = regexp.MustCompile(`^(windows|darwin|linux)/(amd64|arm64|386)$`)
	installRe  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func (r *Report) validate() error {
	if r.Schema != 1 {
		return errors.New("schema")
	}
	if _, ok := kinds[r.Kind]; !ok {
		return errors.New("kind")
	}
	if !versionRe.MatchString(r.Version) || !buildRe.MatchString(r.Build) || !platformRe.MatchString(r.Platform) || !installRe.MatchString(r.Install) {
		return errors.New("meta")
	}
	if !utf8.ValidString(r.Summary) || !utf8.ValidString(r.Stack) || len(r.Summary) > maxSummary*4 || len(r.Stack) > maxStack {
		return errors.New("text")
	}
	if !utf8.ValidString(r.Logs) || len(r.Logs) > maxLogs {
		return errors.New("logs")
	}
	if len(r.Report) > 0 {
		data, err := boundedDiagnostic(r.Report, true)
		if err != nil {
			return err
		}
		r.Report = data
	}
	r.Summary = scrub(r.Summary, maxSummary)
	r.Stack = scrubStack(r.Stack)
	r.Logs = scrubLogs(r.Logs)
	if _, err := time.Parse(time.RFC3339, r.At); err != nil {
		r.At = ""
	}
	return nil
}

var errDiagnostic = errors.New("invalid or excessive diagnostic JSON")

func boundedDiagnostic(data json.RawMessage, redact bool) (json.RawMessage, error) {
	if len(data) == 0 {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(data) > maxDetails || len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errDiagnostic
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !diagnosticShapeOK(dec) {
		return nil, errDiagnostic
	}
	if !redact {
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			return nil, errDiagnostic
		}
		return compact.Bytes(), nil
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil {
		return nil, errDiagnostic
	}
	out, err := json.Marshal(redactDiagnosticIPs(value))
	if err != nil || len(out) > maxDetails {
		return nil, errDiagnostic
	}
	return out, nil
}

func diagnosticShapeOK(dec *json.Decoder) bool {
	depth, nodes := 0, 0
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := token.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					_, err = dec.Token()
					return err == io.EOF
				}
				continue
			}
		}
		nodes++
		if depth > maxDiagnosticDepth || nodes > maxDiagnosticNodes {
			return false
		}
	}
}

var diagnosticIP = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?\b|\[?\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){3,7}\b\]?(:\d{1,5})?`)

func redactDiagnosticIPs(value any) any {
	switch v := value.(type) {
	case string:
		return diagnosticIP.ReplaceAllString(v, "<ip>")
	case []any:
		for i := range v {
			v[i] = redactDiagnosticIPs(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[diagnosticIP.ReplaceAllString(k, "<ip>")] = redactDiagnosticIPs(item)
		}
		return out
	}
	return value
}

// scrubLogs вычищает журнал построчно теми же правилами, что и текст.
func scrubLogs(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l = scrub(l, maxLogLine); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// Вторая линия защиты: клиент уже вычищает адреса и пути, но сервер
// повторяет это сам, чтобы старая или подделанная сборка не принесла в
// репозиторий IP или домашний каталог пользователя.
var scrubbers = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]{1,15}://\S+`), "<url>"},
	{regexp.MustCompile(`[\p{L}\p{N}_.+-]+@[\p{L}\p{N}-]+(\.[\p{L}\p{N}-]+)+`), "<email>"},
	{regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?\b`), "<ip>"},
	{regexp.MustCompile(`\[?\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){3,7}\b\]?(:\d{1,5})?`), "<ip>"},
	// Имя пользователя бывает с пробелом: путь продолжается через пробел,
	// пока следующее слово кончается разделителем каталога. Каталог
	// пользователя без хвоста вычищается до кавычки или конца строки.
	// Двоеточие в именах Windows запрещено: текст ошибки после «: » остаётся.
	{regexp.MustCompile(`(?i)[A-Za-z]:\\Users\\[^\\/:"'<>|*?\r\n]+(["']|$)`), "<path>${1}"},
	{regexp.MustCompile(`[A-Za-z]:\\[^\s:"'<>|*?]*(?: +[^\s:"'<>|*?\\/]+\\[^\s:"'<>|*?]*)*`), "<path>"},
	{regexp.MustCompile(`/(?:Users|home)/[^/:"'<>|\r\n]+(["']|$)`), "<path>${1}"},
	{regexp.MustCompile(`/(Users|home|root|private|var/folders)/[^\s:"'<>|]*(?: +[^\s:"'<>|/]+/[^\s:"'<>|]*)*`), "<path>"},
	{regexp.MustCompile(`[A-Za-z0-9+/_=-]{40,}`), "<token>"},
}

var hostRe = regexp.MustCompile(`(?i)\b([a-z0-9-]{1,63}\.)+([a-z]{2,24}|xn--[a-z0-9-]{1,59})\b`)

// hostReIDN — имена с национальными символами (пример.рф). \b в RE2 знает
// только ASCII, поэтому границы не нужны: из таких совпадений вычищаются
// лишь те, где есть не-ASCII символ, остальные разбирает hostRe.
var hostReIDN = regexp.MustCompile(`([\p{L}\p{N}-]{1,63}\.)+\p{L}{2,24}`)

// serviceDomains — домены сервисов, ради которых работает обход. Они не
// говорят ничего о пользователе, а без них по журналу не понять, что сломалось.
// Список совпадает с ui/autoreport_scrub.go.
var serviceDomains = []string{
	"discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net", "discord.co",
	"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "google.com", "gstatic.com", "googleapis.com",
	"telegram.org", "t.me", "telegra.ph", "cdn-telegram.org",
	"cloudflare.com", "cloudflareclient.com", "cloudflare-dns.com", "ya.ru", "vk.com",
}

func allowedHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	for _, d := range serviceDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func scrub(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	for _, x := range scrubbers {
		s = x.re.ReplaceAllString(s, x.with)
	}
	s = hostReIDN.ReplaceAllStringFunc(s, func(h string) string {
		for _, r := range h {
			if r >= utf8.RuneSelf {
				return "<host>"
			}
		}
		return h
	})
	s = hostRe.ReplaceAllStringFunc(s, func(h string) string {
		if strings.HasSuffix(strings.ToLower(h), ".go") || allowedHost(h) {
			return h
		}
		return "<host>"
	})
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit]) + "…"
	}
	return s
}

var (
	goroutineRe = regexp.MustCompile(`^goroutine \d+( gp=0x[0-9a-f]+ m=(\d+ mp=0x[0-9a-f]+|nil))? \[[^\]]{1,80}\]:$`)
	exceptionRe = regexp.MustCompile(`^Exception 0x[0-9a-f]+ 0x[0-9a-f]+ 0x[0-9a-f]+ 0x[0-9a-f]+$`)
	pcRe        = regexp.MustCompile(`^PC=0x[0-9a-f]+$`)
	funcRe      = regexp.MustCompile(`^([A-Za-z0-9_./*()\[\]{},:~-]{1,300})\([^()]*\)$`)
	createdRe   = regexp.MustCompile(`^created by [A-Za-z0-9_./*()\[\]{},:~-]{1,300}( in goroutine \d+)?$`)
	fileRe      = regexp.MustCompile(`^(\S{1,400}\.(go|s)):(\d{1,7})( \+0x[0-9a-f]+)?( fp=0x[0-9a-f]+ sp=0x[0-9a-f]+ pc=0x[0-9a-f]+)?$`)
)

// scrubStack оставляет из стека Go только форму: строки panic, заголовки
// горутин, имена функций без аргументов и файл:строку без абсолютных путей.
func scrubStack(s string) string {
	var out []string
	size := 0
	for _, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(raw)
		var keep string
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "panic:") || strings.HasPrefix(line, "fatal error:"):
			keep = scrub(line, 300)
		case goroutineRe.MatchString(line), createdRe.MatchString(line),
			exceptionRe.MatchString(line), pcRe.MatchString(line),
			line == "signal arrived during external code execution":
			keep = line
		case fileRe.MatchString(line):
			m := fileRe.FindStringSubmatch(line)
			keep = "\t" + trimSourcePath(m[1]) + ":" + m[3]
		case funcRe.MatchString(line):
			keep = funcRe.FindStringSubmatch(line)[1] + "(...)"
		default:
			continue
		}
		if size+len(keep) > maxStack || len(out) >= 200 {
			break
		}
		out = append(out, keep)
		size += len(keep) + 1
	}
	return strings.Join(out, "\n")
}

func trimSourcePath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if i := strings.Index(p, "/evasion/"); i >= 0 && (strings.Contains(p[:i], ":") || strings.HasPrefix(p, "/")) {
		return "evasion/" + p[i+len("/evasion/"):]
	}
	if strings.Contains(p, ":") || strings.HasPrefix(p, "/") {
		parts := strings.Split(p, "/")
		return strings.Join(parts[max(0, len(parts)-2):], "/")
	}
	return p
}

var digitsRe = regexp.MustCompile(`\d+|0x[0-9a-f]+`)

// manualID — номер ручного отчёта: свой у каждой отправки.
func (r *Report) manualID() string {
	sum := sha256.Sum256([]byte(r.Install + "\n" + r.At + "\n" + r.Summary + "\n" + r.Logs))
	return hex.EncodeToString(sum[:6])
}

func (r *Report) legacyFingerprint() string {
	sig := r.Kind + "\n"
	if r.Stack != "" {
		funcs := 0
		for _, l := range strings.Split(r.Stack, "\n") {
			switch {
			case exceptionRe.MatchString(l):
				sig += strings.Join(strings.Fields(l)[:2], " ") + "\n"
			case strings.HasPrefix(l, "panic:") || strings.HasPrefix(l, "fatal error:"):
				sig += digitsRe.ReplaceAllString(l, "N") + "\n"
			case strings.HasSuffix(l, "(...)") && funcs < 5 && !strings.HasPrefix(l, "runtime.") && !strings.HasPrefix(l, "panic("):
				sig += l + "\n"
				funcs++
			}
		}
	} else {
		sig += digitsRe.ReplaceAllString(r.Summary, "N")
	}
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:6])
}

func (r *Report) service() string {
	if r.Kind != "bypass_broken" {
		return ""
	}
	_, names, ok := strings.Cut(r.Summary, " мин: ")
	if !ok {
		return ""
	}
	var services []string
	for _, svc := range []string{"Discord", "Instagram", "Telegram", "Threads", "YouTube"} {
		for _, name := range strings.Split(names, ", ") {
			base, _, _ := strings.Cut(name, " · ")
			if strings.EqualFold(base, svc) && !slices.Contains(services, svc) {
				services = append(services, svc)
			}
		}
	}
	return strings.Join(services, ", ")
}

func (r *Report) fingerprint() string {
	provider := r.geo.ISP
	if r.geo.ASN != 0 {
		provider = fmt.Sprintf("AS%d", r.geo.ASN)
	}
	sum := sha256.Sum256([]byte(r.Kind + "\n" + r.service() + "\n" + provider))
	return hex.EncodeToString(sum[:6])
}
