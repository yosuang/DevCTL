//go:build unix

package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func prepareChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminate(ctx context.Context, pid int) error {
	if pid <= 1 || pid == os.Getpid() {
		return errDidNotExit
	}
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("permission denied stopping pid %d (try: sudo devctl proxy stop): %w", pid, err)
		}
		if errors.Is(err, syscall.ESRCH) {
			if err := syscall.Kill(pid, syscall.SIGTERM); errors.Is(err, syscall.EPERM) {
				return fmt.Errorf("permission denied stopping pid %d (try: sudo devctl proxy stop): %w", pid, err)
			}
		}
	}
	if waitUntilDead(ctx, pid, 5*time.Second) {
		return nil
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("permission denied killing pid %d (try: sudo devctl proxy stop): %w", pid, err)
	}
	if waitUntilDead(ctx, pid, 2*time.Second) {
		return nil
	}
	return errDidNotExit
}
