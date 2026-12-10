package strategy

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/fitting-1c/evasion/internal/tlsfake"
)

// Пресеты фейка из файла: новые нагрузки без пересборки движка. Формат:
//
//	{"payloads": [
//	  {"name": "user_example", "sni": "www.example.com"},
//	  {"name": "user_raw", "hex": "160301..."}
//	]}
//
// Запись задаёт либо SNI (движок соберёт безобидный ClientHello с этим именем),
// либо готовые байты в hex. Имя обязано начинаться с "user_", чтобы не
// совпасть со встроенными пресетами.
const (
	fakeFileMaxBytes   = 256 << 10
	fakeFileMaxEntries = 32
)

var fakeNamePattern = regexp.MustCompile(`^user_[a-z0-9_]{1,40}$`)

type fakeFileEntry struct {
	Name string `json:"name"`
	SNI  string `json:"sni,omitempty"`
	Hex  string `json:"hex,omitempty"`
}

// LoadFakePresetFile читает пресеты из path и делает их доступными по имени
// (FakePreset, валидация стратегий, генератор). Отсутствующий файл — не
// ошибка. Негодные записи пропускаются и перечисляются в skipped; встроенные
// пресеты остаются как были при любом исходе.
func LoadFakePresetFile(path string) (loaded int, skipped []string, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		fakeExtra.Store(nil)
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, fakeFileMaxBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(data) > fakeFileMaxBytes {
		return 0, nil, fmt.Errorf("файл пресетов больше %d КБ", fakeFileMaxBytes>>10)
	}
	var doc struct {
		Payloads []fakeFileEntry `json:"payloads"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, nil, fmt.Errorf("файл пресетов: %w", err)
	}
	extra := map[string][]byte{}
	limit := DefaultLimits().MaxFakePayload
	for i, e := range doc.Payloads {
		if len(extra) >= fakeFileMaxEntries {
			skipped = append(skipped, fmt.Sprintf("%s: больше %d записей", e.Name, fakeFileMaxEntries))
			continue
		}
		b, why := fakeFromEntry(e, limit)
		if why == "" && extra[e.Name] != nil {
			why = "имя повторяется"
		}
		if why != "" {
			name := e.Name
			if name == "" {
				name = fmt.Sprintf("#%d", i+1)
			}
			skipped = append(skipped, name+": "+why)
			continue
		}
		extra[e.Name] = b
	}
	if len(extra) == 0 {
		fakeExtra.Store(nil)
	} else {
		fakeExtra.Store(&extra)
	}
	return len(extra), skipped, nil
}

func fakeFromEntry(e fakeFileEntry, limit int) ([]byte, string) {
	if !fakeNamePattern.MatchString(e.Name) {
		return nil, "имя должно быть user_ и латиница, цифры, _"
	}
	if (e.SNI == "") == (e.Hex == "") {
		return nil, "нужно ровно одно из sni и hex"
	}
	if e.SNI != "" {
		if !fakeHostOK(e.SNI) {
			return nil, "недопустимое имя узла"
		}
		limit = min(limit, MaxTCPFakePayload)
		b, ok := tlsfake.FreshClientHello(strings.ToLower(e.SNI), limit, false)
		if !ok {
			return nil, fmt.Sprintf("длиннее %d байт", limit)
		}
		return b, ""
	}
	b, err := hex.DecodeString(strings.TrimSpace(e.Hex))
	if err != nil || len(b) == 0 {
		return nil, "hex не разбирается"
	}
	if len(b) > limit {
		return nil, fmt.Sprintf("длиннее %d байт", limit)
	}
	return b, ""
}

func fakeHostOK(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	return true
}
