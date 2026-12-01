//go:build windows

package windivert

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWinDivertLoaderRequiresAbsolutePath(t *testing.T) {
	if _, err := loadWinDivert("WinDivert.dll"); err == nil {
		t.Fatal("loaded WinDivert using a relative path")
	}
}

func TestNativeReceiveShutdownUnblocks(t *testing.T) {
	path := os.Getenv("EVASION_WINDIVERT_TEST_DLL")
	if path == "" {
		t.Skip("native driver test")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	api, err := loadWinDivert(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.openNetwork("false", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	done := make(chan error, 1)
	go func() { _, err := h.Recv(); done <- err }()
	if err = h.ShutdownReceive(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("shutdown produced a packet")
		}
	case <-time.After(time.Second):
		t.Fatal("receive stayed blocked")
	}
}
