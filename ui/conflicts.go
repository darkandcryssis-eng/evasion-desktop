package main

import "strings"

// Сторонние средства обхода, которые держат свой перехват WinDivert на том же
// трафике. Два перехватчика применяют десинк друг поверх друга, и обход
// становится нестабильным, поэтому перед запуском движка они останавливаются.
var conflictProcesses = []string{
	"winws.exe", "winws2.exe", "zapret.exe", // zapret
	"goodbyedpi.exe",
	"ciadpi.exe", "byedpi.exe", // byedpi
}

// conflictReport — что сделала подготовка перед запуском движка.
type conflictReport struct {
	Stopped []string
	Failed  []string
}

func isConflictProcess(name string) bool {
	for _, known := range conflictProcesses {
		if strings.EqualFold(name, known) {
			return true
		}
	}
	return false
}

// Имя службы может быть произвольным; сравниваем только её исполняемый файл.
func isConflictService(imagePath string) bool {
	return isConflictProcess(serviceBinary(imagePath))
}

// serviceBinary достаёт имя исполняемого файла из ImagePath службы
// (`"C:\dir with space\winws.exe" --args`, `C:\dir\winws.exe --args`).
func serviceBinary(imagePath string) string {
	path := servicePath(imagePath)
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	return path
}

func servicePath(imagePath string) string {
	s := strings.TrimSpace(imagePath)
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			return strings.TrimPrefix(s[1:1+end], `\??\`)
		}
		return strings.TrimPrefix(s[1:], `\??\`)
	}
	s = strings.TrimPrefix(s, `\??\`)
	// Расширение считается концом пути только перед пробелом или концом строки:
	// `.exe` встречается и в именах каталогов (C:\Users\alex.exeter\...).
	lower := strings.ToLower(s)
	for from := 0; from < len(lower); {
		i := strings.IndexAny(lower[from:], ".")
		if i < 0 {
			break
		}
		end := from + i + 4
		if end <= len(lower) && (lower[from+i:end] == ".exe" || lower[from+i:end] == ".sys") && (end == len(lower) || lower[end] == ' ' || lower[end] == '\t') {
			return s[:end]
		}
		from += i + 1
	}
	return s
}

func resolveDriverPath(imagePath, systemRoot string) string {
	path := servicePath(imagePath)
	if path == "" {
		return ""
	}
	lower := strings.ToLower(path)
	if strings.HasPrefix(lower, `%systemroot%`) {
		path = `\SystemRoot` + path[len(`%systemroot%`):]
		lower = strings.ToLower(path)
	}
	switch {
	case strings.HasPrefix(lower, `\systemroot\`):
		path = strings.TrimSuffix(systemRoot, `\`) + path[len(`\systemroot`):]
	case strings.HasPrefix(lower, `system32\`):
		path = strings.TrimSuffix(systemRoot, `\`) + `\` + path
	}
	return path
}

// staleDriver сообщает, что остановленная запись службы WinDivert осталась от
// удалённой программы обхода: запуск отключён или файла драйвера уже нет. С
// такой записью WinDivertOpen пытается поднять старую службу и отказывает
// (коды 2, 1058), пока запись не удалить. Рабочую чужую запись не трогаем.
func staleDriver(imagePath string, disabled bool, systemRoot string, exists func(string) bool) bool {
	if disabled {
		return true
	}
	path := resolveDriverPath(imagePath, systemRoot)
	if path == "" {
		return false
	}
	// Путь, который не удалось разобрать до абсолютного, не повод удалять запись.
	if len(path) < 3 || path[1] != ':' || strings.Contains(path, "%") {
		return false
	}
	return !exists(path)
}

func driverPathMatches(imagePath, expectedPath, systemRoot string) bool {
	if expectedPath == "" {
		return false
	}
	path := resolveDriverPath(imagePath, systemRoot)
	if path == "" {
		return false
	}
	norm := func(p string) string {
		return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
	}
	return norm(path) == norm(expectedPath)
}

// shouldDeleteDriverService решает, нужно ли удалить остановленную службу
// драйвера WinDivert*. Устаревшие службы (WinDivert14 и др.) удаляются всегда;
// основная служба WinDivert удаляется, если она битая/отключена или указывает
// на чужой WinDivert64.sys, чтобы WinDivertOpen создал чистую запись для
// проверенного файла из runtime\.
func shouldDeleteDriverService(serviceName, imagePath, expectedSys string, disabled bool, systemRoot string, exists func(string) bool) bool {
	if !strings.EqualFold(serviceName, "WinDivert") {
		return true
	}
	if staleDriver(imagePath, disabled, systemRoot, exists) {
		return true
	}
	if expectedSys != "" && imagePath != "" && !driverPathMatches(imagePath, expectedSys, systemRoot) {
		return true
	}
	return false
}

func (r conflictReport) summary() string {
	var parts []string
	if len(r.Stopped) > 0 {
		parts = append(parts, "Остановлено перед запуском: "+strings.Join(r.Stopped, ", ")+".")
	}
	if len(r.Failed) > 0 {
		parts = append(parts, "Не удалось остановить: "+strings.Join(r.Failed, ", ")+" — закройте вручную, иначе обход будет нестабильным.")
	}
	return strings.Join(parts, " ")
}

func conflictItem(r conflictReport) (string, string, string, string) {
	const name = "Другие средства обхода"
	switch {
	case len(r.Failed) > 0:
		return name, "Мешают", "warning", r.summary()
	case len(r.Stopped) > 0:
		return name, "Остановлены", "success", r.summary()
	}
	return name, "Нет", "success", "zapret, GoodbyeDPI и byedpi останавливаются автоматически перед запуском."
}
