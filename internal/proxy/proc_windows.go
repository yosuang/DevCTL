//go:build windows

package proxy

import (
	"context"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

func prepareChild(_ *exec.Cmd) {}

func inspect(pid int) (bool, string) {
	if pid <= 1 {
		return false, ""
	}
	hasSync := true
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		hasSync = false
		handle, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			return false, ""
		}
	}
	defer windows.CloseHandle(handle)
	if hasSync {
		if event, waitErr := windows.WaitForSingleObject(handle, 0); waitErr == nil && event == windows.WAIT_OBJECT_0 {
			return false, ""
		}
	} else {
		var exitCode uint32
		if err := windows.GetExitCodeProcess(handle, &exitCode); err == nil && exitCode != uint32(windows.STATUS_PENDING) {
			return false, ""
		}
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &n); err != nil {
		return true, ""
	}
	return true, windows.UTF16ToString(buf[:n])
}

func waitHandle(ctx context.Context, handle windows.Handle, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			event, err := windows.WaitForSingleObject(handle, 0)
			return err == nil && event == windows.WAIT_OBJECT_0
		}
		waitMs := uint32(max(1, min(rem, 20*time.Millisecond).Milliseconds()))
		event, err := windows.WaitForSingleObject(handle, waitMs)
		if err == nil && event == windows.WAIT_OBJECT_0 {
			return true
		}
		if err != nil {
			return false
		}
		if ctx.Err() != nil {
			finalEvent, finalErr := windows.WaitForSingleObject(handle, 0)
			return finalErr == nil && finalEvent == windows.WAIT_OBJECT_0
		}
	}
}

func terminate(ctx context.Context, pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return errDidNotExit
	}
	hasSync := true
	handle, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		hasSync = false
		handle, err = windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
		if err != nil {
			alive, _ := inspect(pid)
			if !alive {
				return nil
			}
			return err
		}
	}
	err = windows.TerminateProcess(handle, 1)
	if err != nil {
		if hasSync {
			if event, wErr := windows.WaitForSingleObject(handle, 0); wErr == nil && event == windows.WAIT_OBJECT_0 {
				_ = windows.CloseHandle(handle)
				return nil
			}
		}
		_ = windows.CloseHandle(handle)
		alive, _ := inspect(pid)
		if !alive {
			return nil
		}
		return err
	}
	if hasSync {
		dead := waitHandle(ctx, handle, 2*time.Second)
		_ = windows.CloseHandle(handle)
		if dead {
			return nil
		}
		return errDidNotExit
	}
	_ = windows.CloseHandle(handle)
	if waitUntilDead(ctx, pid, 2*time.Second) {
		return nil
	}
	return errDidNotExit
}
