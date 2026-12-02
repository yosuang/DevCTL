//go:build windows

package proxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		t.Fatalf("GetTokenUser: %v", err)
	}
	sidCopy, err := user.User.Sid.Copy()
	if err != nil {
		t.Fatalf("SID.Copy: %v", err)
	}
	runtime.KeepAlive(user)
	return sidCopy
}

func assertCurrentUserOnlyDACL(t *testing.T, path string, wantProtected bool, wantInheritFlags uint8) {
	t.Helper()
	wantSID := currentUserSID(t)

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	defer runtime.KeepAlive(sd)

	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("Control(%s): %v", path, err)
	}
	if wantProtected && control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s: expected SE_DACL_PROTECTED, got control=0x%x", path, control)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL(%s): %v", path, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s: expected non-empty DACL, got dacl=%v sddl=%s", path, dacl, sd.String())
	}
	if wantInheritFlags == 0 && dacl.AceCount != 1 {
		t.Fatalf("%s: expected 1 ACE for non-inheriting ACL, got count=%d sddl=%s", path, dacl.AceCount, sd.String())
	}

	wantMask := uint32(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE)
	hasEffectiveFull := false
	hasInheritFull := false
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatalf("GetAce(%s, %d): %v", path, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%s: expected ACCESS_ALLOWED_ACE_TYPE, got %d (sddl=%s)", path, ace.Header.AceType, sd.String())
		}
		entrySID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !wantSID.Equals(entrySID) {
			t.Fatalf("%s: expected ACE SID %s, got %s (sddl=%s)", path, wantSID.String(), entrySID.String(), sd.String())
		}
		full := ace.Mask == windows.GENERIC_ALL || uint32(ace.Mask)&wantMask == wantMask
		if !full {
			t.Fatalf("%s: insufficient ACE mask 0x%x (want 0x%x, sddl=%s)", path, ace.Mask, wantMask, sd.String())
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
			hasEffectiveFull = true
		}
		if wantInheritFlags != 0 && ace.Header.AceFlags&wantInheritFlags == wantInheritFlags {
			hasInheritFull = true
		}
	}
	if !hasEffectiveFull {
		t.Fatalf("%s: missing effective full-access ACE (sddl=%s)", path, sd.String())
	}
	if wantInheritFlags != 0 && !hasInheritFull {
		t.Fatalf("%s: missing ACE with inherit flags 0x%x (sddl=%s)", path, wantInheritFlags, sd.String())
	}
}

func TestPrepareDirPreservesExistingChildrenAndRestrictsACL(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "persist")
	mihomoDir := filepath.Join(parent, "mihomo")
	if err := os.MkdirAll(mihomoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(mihomoDir, "config.template.yaml")
	if err := os.WriteFile(existing, []byte("mode: rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := prepareDir(mihomoDir); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}

	body, err := os.ReadFile(existing)
	if err != nil || string(body) != "mode: rule\n" {
		t.Fatalf("ReadFile existing child: body=%q err=%v", body, err)
	}
	if err := os.WriteFile(existing, []byte("mode: global\n"), 0o600); err != nil {
		t.Fatalf("WriteFile existing child: %v", err)
	}

	created := filepath.Join(mihomoDir, "new.txt")
	if err := os.WriteFile(created, []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("WriteFile new child: %v", err)
	}
	if got, err := os.ReadFile(created); err != nil || string(got) != "ok\n" {
		t.Fatalf("ReadFile new child: body=%q err=%v", got, err)
	}

	wantInherit := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
	assertCurrentUserOnlyDACL(t, parent, true, wantInherit)
	assertCurrentUserOnlyDACL(t, mihomoDir, true, wantInherit)
	assertCurrentUserOnlyDACL(t, existing, false, 0)
	assertCurrentUserOnlyDACL(t, created, false, 0)
}

func TestPrepareDirHealsChildLockedByNoInheritance(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "persist")
	mihomoDir := filepath.Join(parent, "mihomo")
	if err := os.MkdirAll(mihomoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(mihomoDir, "config.template.yaml")
	const want = "mode: rule\n"
	if err := os.WriteFile(existing, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restrictToCurrentUser(mihomoDir, windows.NO_INHERITANCE); err != nil {
		t.Fatalf("restrictToCurrentUser(NO_INHERITANCE): %v", err)
	}
	if _, err := os.ReadFile(existing); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission error after NO_INHERITANCE, got %v", err)
	}

	if err := prepareDir(mihomoDir); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatalf("ReadFile after heal: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWritePrivateAndSyncDir(t *testing.T) {
	dir := activeRuntimeDir(t.TempDir())
	if err := prepareDir(dir); err != nil {
		t.Fatalf("prepareDir: %v", err)
	}
	target := filepath.Join(dir, "config.yaml")
	if err := writePrivate(target, []byte("first\n")); err != nil {
		t.Fatalf("writePrivate create: %v", err)
	}
	if err := writePrivate(target, []byte("second\n")); err != nil {
		t.Fatalf("writePrivate overwrite: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "second\n" {
		t.Fatalf("ReadFile target: body=%q err=%v", got, err)
	}
	assertCurrentUserOnlyDACL(t, target, true, 0)

	err = syncDir(filepath.Join(dir, "does-not-exist"))
	if err == nil || !strings.Contains(err.Error(), "copy_incomplete") {
		t.Fatalf("expected copy_incomplete for nonexistent dir, got %v", err)
	}
}

func TestTerminateWaitsForHandleReleaseBeforeRemoveAll(t *testing.T) {
	useCore(t, "listen")

	for i := range 5 {
		dir := t.TempDir()
		keep(t, dir)
		writeTestTemplate(t, dir)

		if _, err := callStartOpts(t, StartOptions{
			ConfigDir: dir,
			CorePath:  corePath,
			Direct:    true,
			In:        strings.NewReader(exampleURI),
			TUN:       TUNOff,
		}); err != nil {
			t.Fatalf("cycle %d Start: %v", i, err)
		}

		stopOut, err := callStop(t, dir)
		if err != nil || strings.TrimSpace(stopOut) != "stopped" {
			t.Fatalf("cycle %d Stop: err=%v out=%q", i, err, stopOut)
		}
		if _, statErr := os.Stat(activeRuntimeDir(dir)); !os.IsNotExist(statErr) {
			t.Fatalf("cycle %d runtime dir should be removed after Stop, statErr=%v", i, statErr)
		}
	}

	// Verify terminate waits until the kernel closes child handles (core.log),
	// so even a bare os.RemoveAll immediately after terminate succeeds.
	for i := range 5 {
		subDir := filepath.Join(t.TempDir(), "runtime")
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		port, err := findAvailableMixedPort(0)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(subDir, "config.yaml")
		cfgBody := fmt.Sprintf("bind-address: \"127.0.0.1\"\nmixed-port: %d\n", port)
		if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(subDir, "core.log")
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(corePath, "-f", cfgPath)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			t.Fatal(err)
		}
		_ = logFile.Close()
		t.Cleanup(func() { _ = cmd.Wait() })

		if err := terminate(t.Context(), cmd.Process.Pid); err != nil {
			t.Fatalf("direct cycle %d terminate: %v", i, err)
		}
		if err := os.RemoveAll(subDir); err != nil {
			t.Fatalf("direct cycle %d os.RemoveAll immediately after terminate: %v", i, err)
		}
	}
}
