package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fitting-1c/evasion/internal/enginelock"
)

// forgetNetworkFiles — выученные способы обхода, разложенные по отпечатку сети
// ({"networks": {отпечаток: ...}}): из них убирается только запись этой сети.
var forgetNetworkFiles = []string{"rotation.json", "telegram_rotation.json", evolveFile, youtubeEvolveFile}

// forgetNetworkCommand стирает то, что движок выучил про текущую сеть, чтобы
// следующий запуск подобрал способы обхода заново. Записи других сетей,
// устройства WARP и рабочие адреса не трогаются: адреса и так перепроверяются
// при запуске.
func forgetNetworkCommand(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("forget-network", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "машинно-читаемый вывод")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("неожиданный аргумент %q", fs.Arg(0))
	}
	if live, _ := enginelock.ListLive(filepath.Join(defaultStateDir, "engine.lock"), nil); len(live) > 0 {
		return errors.New("сначала остановите обход")
	}
	keys := []string{networkFingerprint(), youtubeNetworkFingerprint()}
	if keys[0] == "" && keys[1] == "" {
		return errors.New("не удалось определить текущую сеть")
	}
	removed := 0
	for _, name := range forgetNetworkFiles {
		n, err := forgetNetworkEntries(filepath.Join(defaultStateDir, name), keys)
		if err != nil {
			return err
		}
		removed += n
	}
	// Запомненный профиль YouTube один на все сети и привязан к последней.
	if err := os.Remove(filepath.Join(defaultStateDir, "youtube-known-good.json")); err == nil {
		removed++
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(map[string]int{"removed": removed})
	}
	fmt.Printf("стёрто записей о сети: %d\n", removed)
	return nil
}

// forgetNetworkEntries убирает из документа записи сетей keys, сохраняя
// остальные поля и сети. Нечитаемый документ движок и так отбрасывает — его
// здесь не трогаем.
func forgetNetworkEntries(path string, keys []string) (int, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var doc map[string]json.RawMessage
	var networks map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil || json.Unmarshal(doc["networks"], &networks) != nil {
		return 0, nil
	}
	removed := 0
	for _, key := range keys {
		if _, ok := networks[key]; key != "" && ok {
			delete(networks, key)
			removed++
		}
	}
	if removed == 0 {
		return 0, nil
	}
	if doc["networks"], err = json.Marshal(networks); err != nil {
		return 0, err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o644); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return removed, nil
}
