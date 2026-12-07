package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Вычистка текста перед автоотправкой. Первая линия защиты: в отчёт не должны
// попасть IP-адреса, имена сайтов, ссылки, почта, ключи и личные пути. Сервер
// (server/report-relay/report.go) повторяет те же правила второй раз.

var reportScrubbers = []struct {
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

var reportHostRe = regexp.MustCompile(`(?i)\b([a-z0-9-]{1,63}\.)+([a-z]{2,24}|xn--[a-z0-9-]{1,59})\b`)

// reportHostReIDN — имена с национальными символами (пример.рф). \b в RE2 знает
// только ASCII, поэтому границы не нужны: из таких совпадений вычищаются
// лишь те, где есть не-ASCII символ, остальные разбирает reportHostRe.
var reportHostReIDN = regexp.MustCompile(`([\p{L}\p{N}-]{1,63}\.)+\p{L}{2,24}`)

// reportServiceDomains — домены сервисов, ради которых работает обход. О
// пользователе они ничего не говорят, а без них по журналу не понять, что
// сломалось. Список совпадает с server/report-relay/report.go.
var reportServiceDomains = []string{
	"discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net", "discord.co",
	"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "google.com", "gstatic.com", "googleapis.com",
	"telegram.org", "t.me", "telegra.ph", "cdn-telegram.org",
	"cloudflare.com", "cloudflareclient.com", "cloudflare-dns.com", "ya.ru", "vk.com",
}

func reportAllowedHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	for _, d := range reportServiceDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// scrubReportLines вычищает строки журнала по одной и оставляет последние,
// пока они помещаются в limit байт.
func scrubReportLines(lines []string, perLine, limit int) string {
	out := make([]string, 0, len(lines))
	size := 0
	for i := len(lines) - 1; i >= 0; i-- {
		l := scrubReportText(lines[i], perLine)
		if l == "" {
			continue
		}
		if size+len(l)+1 > limit {
			break
		}
		out = append(out, l)
		size += len(l) + 1
	}
	slices.Reverse(out)
	return strings.Join(out, "\n")
}

func scrubReportText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	for _, x := range reportScrubbers {
		s = x.re.ReplaceAllString(s, x.with)
	}
	s = reportHostReIDN.ReplaceAllStringFunc(s, func(h string) string {
		for _, r := range h {
			if r >= utf8.RuneSelf {
				return "<host>"
			}
		}
		return h
	})
	s = reportHostRe.ReplaceAllStringFunc(s, func(h string) string {
		if strings.HasSuffix(strings.ToLower(h), ".go") || reportAllowedHost(h) {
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
	stackGoroutineRe = regexp.MustCompile(`^goroutine \d+( gp=0x[0-9a-f]+ m=(\d+ mp=0x[0-9a-f]+|nil))? \[[^\]]{1,80}\]:$`)
	// Исключение Windows (обычно в системной DLL или WebView2): Go печатает
	// его без строки panic/fatal error.
	stackExceptionRe = regexp.MustCompile(`^Exception 0x[0-9a-f]+ 0x[0-9a-f]+ 0x[0-9a-f]+ 0x[0-9a-f]+$`)
	stackPCRe        = regexp.MustCompile(`^PC=0x[0-9a-f]+$`)
	stackFuncRe      = regexp.MustCompile(`^([A-Za-z0-9_./*()\[\]{},:~-]{1,300})\([^()]*\)$`)
	stackCreatedRe   = regexp.MustCompile(`^created by [A-Za-z0-9_./*()\[\]{},:~-]{1,300}( in goroutine \d+)?$`)
	stackFileRe      = regexp.MustCompile(`^(\S{1,400}\.(go|s)):(\d{1,7})( \+0x[0-9a-f]+)?( fp=0x[0-9a-f]+ sp=0x[0-9a-f]+ pc=0x[0-9a-f]+)?$`)
)

const maxReportStack = 16 << 10

// scrubStack оставляет из стека Go только форму: строки panic, заголовки
// горутин, имена функций без аргументов и файл:строку без абсолютных путей.
// Значения аргументов (адреса, указатели) и текст вне стека отбрасываются.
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
			keep = scrubReportText(line, 300)
		case stackGoroutineRe.MatchString(line), stackCreatedRe.MatchString(line),
			stackExceptionRe.MatchString(line), stackPCRe.MatchString(line),
			line == "signal arrived during external code execution":
			keep = line
		case stackFileRe.MatchString(line):
			m := stackFileRe.FindStringSubmatch(line)
			keep = "\t" + trimStackPath(m[1]) + ":" + m[3]
		case stackFuncRe.MatchString(line):
			keep = stackFuncRe.FindStringSubmatch(line)[1] + "(...)"
		default:
			continue
		}
		if size+len(keep) > maxReportStack || len(out) >= 200 {
			break
		}
		out = append(out, keep)
		size += len(keep) + 1
	}
	return strings.Join(out, "\n")
}

func trimStackPath(p string) string {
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

// panicStack вырезает из журнала текст паники Go: от строки "panic:" или
// "fatal error:" до конца. Пустая строка — паники в журнале нет.
func panicStack(lines []string) string {
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "panic:") || strings.HasPrefix(t, "fatal error:") || stackExceptionRe.MatchString(t) {
			return strings.Join(lines[i:], "\n")
		}
	}
	return ""
}

var reportDigitsRe = regexp.MustCompile(`\d+|0x[0-9a-f]+`)

// reportFingerprint — для локального антиспама: одна и та же ошибка не
// отправляется чаще раза в autoReportRepeat.
func reportFingerprint(kind, summary, stack string) string {
	if stackExceptionRe.MatchString(summary) {
		summary = strings.Join(strings.Fields(summary)[:2], " ")
	}
	sig := kind + "\n" + reportDigitsRe.ReplaceAllString(summary, "N")
	if stack != "" {
		n := 0
		for _, l := range strings.Split(stack, "\n") {
			if stackExceptionRe.MatchString(l) {
				sig += "\n" + strings.Join(strings.Fields(l)[:2], " ")
			} else if strings.HasPrefix(l, "panic:") || strings.HasPrefix(l, "fatal error:") || (strings.HasSuffix(l, "(...)") && n < 5) {
				sig += "\n" + reportDigitsRe.ReplaceAllString(l, "N")
				n++
			}
		}
	}
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:6])
}
