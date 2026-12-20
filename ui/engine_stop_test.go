package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestEngineStopClosesOutputWhenEOFIsDelayed(t *testing.T) {
	if os.Getenv("EVASION_TEST_STOP_EXIT") == "1" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestEngineStopClosesOutputWhenEOFIsDelayed$")
	cmd.Env = append(os.Environ(), "EVASION_TEST_STOP_EXIT=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	cmd.Path = filepath.Join(t.TempDir(), "no-engine")
	stdout, heldWriter := io.Pipe()
	defer heldWriter.Close()
	stderr, unusedWriter := io.Pipe()
	defer unusedWriter.Close()
	m := newEngineManager()
	m.cmd, m.stdin, m.stdout, m.stderr = cmd, stdin, stdout, stderr
	m.ready, m.done = make(chan struct{}), make(chan struct{})
	m.phase = phaseRunning
	var readers sync.WaitGroup
	readers.Go(func() { m.readStdout(stdout) })
	readers.Go(func() { m.readStderr(stderr) })
	go m.wait(cmd, &readers)
	if err := m.stopWithin(0, 2*time.Second); err == nil {
		t.Fatal("expected forced-stop error without pipe EOF")
	}
	if st := m.snapshot(); st.Phase != phaseStopped {
		t.Fatalf("process was not reaped after the readers closed: %+v", st)
	}
}
