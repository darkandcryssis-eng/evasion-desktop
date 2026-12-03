package main

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

type lockedHostsWriter struct {
	hostsWriteFile
	err    error
	writes int
}

func (f *lockedHostsWriter) WriteAt([]byte, int64) (int, error) {
	f.writes++
	return 0, &os.PathError{Op: "write", Path: "hosts", Err: f.err}
}

func TestReplaceHostsContentsDoesNotRollBackRejectedWindowsWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		code error
	}{
		{name: "byte-range lock", code: windows.ERROR_LOCK_VIOLATION},
		{name: "sharing violation", code: windows.ERROR_SHARING_VIOLATION},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &lockedHostsWriter{err: tc.code}
			err := replaceHostsContents(f, []byte("new hosts"), []byte("original hosts"))
			var unavailable *hostsUnavailableError
			if !errors.As(err, &unavailable) || !errors.Is(err, tc.code) || f.writes != 1 {
				t.Fatalf("expected a recoverable lock with no rollback, got %v after %d writes", err, f.writes)
			}
		})
	}
}
