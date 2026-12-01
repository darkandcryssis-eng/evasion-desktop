package enginelock

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestEngineLockWorker(t *testing.T) {
	path := os.Getenv("EVASION_TEST_ENGINE_LOCK")
	if path == "" {
		return
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		if _, err := os.Stat(path + ".start"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("start signal missing")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err := Acquire(Options{Path: path, Filter: "tcp", Alive: func(int) bool { return true }})
	switch {
	case err == nil:
		t.Log("registered engine")
	case errors.Is(err, ErrConflict):
		t.Log("rejected duplicate")
	default:
		t.Fatal(err)
	}
}

func TestConcurrentEngineProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.lock")
	workers := make([]*exec.Cmd, 4)
	outputs := make([]bytes.Buffer, len(workers))
	for i := range workers {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEngineLockWorker$", "-test.v")
		cmd.Env = append(os.Environ(), "EVASION_TEST_ENGINE_LOCK="+path)
		cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		workers[i] = cmd
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
	}
	if err := os.WriteFile(path+".start", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var registered, duplicates int
	for i, cmd := range workers {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("worker %d: %v\n%s", i, err, &outputs[i])
		}
		if bytes.Contains(outputs[i].Bytes(), []byte("registered engine")) {
			registered++
		}
		if bytes.Contains(outputs[i].Bytes(), []byte("rejected duplicate")) {
			duplicates++
		}
	}
	if registered != 1 || duplicates != len(workers)-1 {
		t.Fatalf("registered=%d, rejected=%d", registered, duplicates)
	}
}
