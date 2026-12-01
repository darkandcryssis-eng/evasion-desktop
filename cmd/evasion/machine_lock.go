package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fitting-1c/evasion/internal/enginelock"
)

// Замки в state\ видят только копии движка из одной папки. Две копии из
// разных папок (приложение и сборка рядом с исходниками) раньше запускались
// вместе, обрабатывали одни и те же пакеты дважды и рвали соединения. Замок
// на всю машину отказывает второй копии с тем же контуром.

// machineLockEnv задаёт каталог общих замков; нужен тестам.
const machineLockEnv = "EVASION_MACHINE_LOCK_DIR"

func machineLockDir() string {
	if dir := os.Getenv(machineLockEnv); dir != "" {
		return dir
	}
	if runtime.GOOS != "windows" {
		return ""
	}
	base := os.Getenv("ProgramData")
	if base == "" {
		return ""
	}
	return filepath.Join(base, "evasion-desktop", "locks")
}

// stateLocks — замок контура в state\ и его пара на всю машину.
type stateLocks []*enginelock.Lock

func (l stateLocks) Release() error {
	var first error
	for i := len(l) - 1; i >= 0; i-- {
		if err := l[i].Release(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// acquireStateLock берёт замок name в dir и такой же на всю машину. Сбой
// общего каталога (нет прав, нет диска) запуск не останавливает: защита
// вспомогательная, отказывает только настоящий конфликт.
func acquireStateLock(dir, name, filter string, pid int) (stateLocks, error) {
	local, err := enginelock.Acquire(enginelock.Options{Path: filepath.Join(dir, name), Filter: filter, SelfPID: pid})
	if err != nil {
		return nil, err
	}
	locks := stateLocks{local}
	shared := machineLockDir()
	if shared == "" {
		return locks, nil
	}
	global, err := enginelock.Acquire(enginelock.Options{Path: filepath.Join(shared, name), Filter: filter, SelfPID: pid})
	if errors.Is(err, enginelock.ErrConflict) {
		_ = local.Release()
		return nil, fmt.Errorf("%w\nДругая копия evasion из другой папки уже ведёт этот контур. Закройте её (приложение или окно cmd) и повторите запуск.", err)
	}
	if err == nil {
		locks = append(locks, global)
	}
	return locks, nil
}
