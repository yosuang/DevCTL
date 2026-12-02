//go:build windows

package proxy

import (
	"errors"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

// restrictToCurrentUser replaces the DACL with one explicit entry for the
// current user. The DACL is protected, so it is not inherited from parent
// folders; directories use SUB_CONTAINERS_AND_OBJECTS_INHERIT so existing and
// newly created children inherit current-user-only access instead of having
// inherited ACEs stripped to an empty DACL, while files use NO_INHERITANCE.
func restrictToCurrentUser(path string, inheritance uint32) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return local("copy_incomplete", "file protection could not be applied")
	}
	sid := user.User.Sid
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	defer runtime.KeepAlive(user)

	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, nil)
	if err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
	if err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	return nil
}

func restrictDir(path string) error {
	return restrictToCurrentUser(path, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

func restrictFile(path string) error {
	return restrictToCurrentUser(path, windows.NO_INHERITANCE)
}

// openForSync opens a writable handle. FlushFileBuffers rejects a read-only one.
func openForSync(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR, 0o600)
}

func syncFile(path string) error {
	f, err := openForSync(path)
	if err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	return nil
}

func syncDir(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return local("copy_incomplete", "file protection could not be applied")
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			if f, openErr := os.Open(path); openErr == nil {
				info, statErr := f.Stat()
				_ = f.Close()
				if statErr == nil && info.IsDir() {
					return nil
				}
			}
		}
		return local("copy_incomplete", "file protection could not be applied")
	}
	defer windows.CloseHandle(h)

	err = windows.FlushFileBuffers(h)
	if err == nil || errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil
	}
	return local("copy_incomplete", "file protection could not be applied")
}

func executableMode(_ os.FileMode) bool {
	return true
}

func caseFoldPaths() bool {
	return true
}

func removeDirTree(dir string) error {
	var err error
	for attempt := 0; attempt < 25; attempt++ {
		err = os.RemoveAll(dir)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_ACCESS_DENIED) &&
			!errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}
