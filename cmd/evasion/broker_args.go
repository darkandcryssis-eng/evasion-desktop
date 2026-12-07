//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fitting-1c/evasion/internal/config"
)

type brokerFlagKind int

const (
	brokerBool brokerFlagKind = iota
	brokerValue
	// brokerPath — путь, который root откроет на чтение или запись: только
	// внутри рабочего каталога оболочки.
	brokerPath
	// brokerListen — адрес прослушивания: только петля.
	brokerListen
)

// brokerFlags — белый список флагов, которые посредник передаёт движку под
// root. Всё, чего нет в списке, отклоняется: пользовательский процесс не
// должен управлять root-движком сверх того, что делает оболочка.
var brokerFlags = map[string]map[string]brokerFlagKind{
	"run": {
		"mode": brokerValue, "listen": brokerListen, "config": brokerPath,
		"observe": brokerBool, "quic": brokerValue, "groups": brokerValue,
		"albion-route": brokerBool, "site-reserve": brokerBool, "radius": brokerValue,
		"state-dir": brokerPath, "replan": brokerValue, "auto": brokerBool,
		"search": brokerBool, "voice": brokerValue, "youtube-profile": brokerValue,
		"discord-tunnel-profile": brokerPath, "youtube-tunnel-profile": brokerPath,
		"telegram-tunnel-profile": brokerPath, "ip-list": brokerPath,
		"rtc-redirect": brokerBool, "json": brokerBool, "stop-on-stdin-eof": brokerBool,
		"game-vless-profile": brokerPath, "game-socks": brokerListen, "game-only": brokerBool,
		"game-adaptive": brokerBool, "game-mode": brokerValue, "game-protocol": brokerValue,
		"game-exe": brokerValue,
	},
	"doctor":          {"config": brokerPath, "state-dir": brokerPath, "json": brokerBool},
	"cleanup":         {"json": brokerBool, "dry-run": brokerBool, "force": brokerBool},
	"youtube-tune":    {"config": brokerPath},
	"youtube-probe":   {"target": brokerValue, "protocol": brokerValue},
	"youtube-profile": {"config": brokerPath, "profile": brokerValue, "quic": brokerValue},
}

// checkBrokerArgs проверяет аргументы команды, которую посредник запустит
// от root в каталоге dir. Разбор повторяет пакет flag: -name, --name,
// -name=value и -name value; позиционные аргументы не допускаются.
func checkBrokerArgs(args []string, dir string) error {
	if len(args) == 0 {
		return errors.New("пустая команда")
	}
	allowed, ok := brokerFlags[args[0]]
	if !ok {
		return fmt.Errorf("команда %q не выполняется от root", args[0])
	}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		name, ok := strings.CutPrefix(arg, "--")
		if !ok {
			name, ok = strings.CutPrefix(arg, "-")
		}
		if !ok || name == "" || strings.HasPrefix(name, "-") {
			return fmt.Errorf("недопустимый аргумент %q", arg)
		}
		name, value, hasValue := strings.Cut(name, "=")
		kind, ok := allowed[name]
		if !ok {
			return fmt.Errorf("флаг -%s не разрешён для %s", name, args[0])
		}
		if kind == brokerBool {
			if hasValue && value != "true" && value != "false" {
				return fmt.Errorf("флаг -%s: ожидалось true или false", name)
			}
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return fmt.Errorf("флаг -%s без значения", name)
			}
			i++
			value = args[i]
		}
		switch kind {
		case brokerPath:
			if !pathInside(dir, value) {
				return fmt.Errorf("флаг -%s: путь %q вне рабочего каталога", name, value)
			}
		case brokerListen:
			if err := config.CheckListen(value); err != nil {
				return fmt.Errorf("флаг -%s: %w", name, err)
			}
		}
	}
	return nil
}

// pathInside сообщает, лежит ли p (относительный — от dir) внутри dir, в
// том числе после раскрытия символических ссылок существующей части пути.
func pathInside(dir, p string) bool {
	if p == "" || strings.ContainsRune(p, 0) {
		return false
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	p = filepath.Clean(p)
	if !within(filepath.Clean(dir), p) {
		return false
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	return within(realDir, resolveExisting(p))
}

// resolveExisting раскрывает ссылки в самой длинной существующей части пути
// и дописывает к ней несуществующий хвост.
func resolveExisting(p string) string {
	rest := ""
	for cur := p; ; {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, rest)
		} else if !errors.Is(err, os.ErrNotExist) {
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func within(dir, p string) bool {
	if p == "" {
		return false
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
