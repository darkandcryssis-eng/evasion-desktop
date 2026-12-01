package enginelock

import (
	"os"

	"golang.org/x/sys/windows"
)

func lockFile(f *os.File) (func(), error) {
	h := windows.Handle(f.Fd())
	var offset windows.Overlapped
	err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset)
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, &offset) }, err
}
