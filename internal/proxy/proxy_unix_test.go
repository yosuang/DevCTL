//go:build unix

package proxy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDeadCoreStaysDownUntilStart(t *testing.T) {
	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "listen")
	writeTestTemplate(t, dir)

	if _, err := callStartOpts(t, StartOptions{ConfigDir: dir, CorePath: corePath, Direct: true, In: strings.NewReader(exampleURI), TUN: TUNOff}); err != nil {
		t.Fatal(err)
	}
	pid := readRuntimePID(t, dir)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for processAlive(pid) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if processAlive(pid) {
		t.Fatal("still alive")
	}
	time.Sleep(150 * time.Millisecond)
	if readRuns(t) != 1 || processAlive(pid) {
		t.Fatal("restarted")
	}
	if _, err := callStartOpts(t, StartOptions{ConfigDir: dir, CorePath: corePath, Direct: true, In: strings.NewReader(exampleURI), TUN: TUNOff}); err != nil || readRuns(t) != 2 {
		t.Fatalf("restart %v runs %d", err, readRuns(t))
	}
}

func TestCancelDuringWaitStopsCore(t *testing.T) {
	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "delay")
	writeTestTemplate(t, dir)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var buf bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- Start(ctx, StartOptions{
			ConfigDir: dir,
			CorePath:  corePath,
			Direct:    true,
			In:        strings.NewReader(exampleURI),
			TUN:       TUNOff,
			Out:       &buf,
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for readRuns(t) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errInterrupted) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wait")
	}
	if strings.Contains(buf.String(), "listening") {
		t.Fatal("output should not report listening")
	}
	if _, statErr := os.Stat(activeRuntimeDir(dir)); !os.IsNotExist(statErr) {
		t.Fatal("runtime remains")
	}
}
