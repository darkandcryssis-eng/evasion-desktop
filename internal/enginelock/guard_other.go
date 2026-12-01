//go:build !windows

package enginelock

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) (func(), error) {
	fd := int(f.Fd())
	for {
		if err := unix.Flock(fd, unix.LOCK_EX); err != unix.EINTR {
			return func() { _ = unix.Flock(fd, unix.LOCK_UN) }, err
		}
	}
}
