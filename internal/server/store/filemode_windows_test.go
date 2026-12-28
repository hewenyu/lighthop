//go:build windows

package store_test

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func assertSQLiteOwnerOnlyFile(t *testing.T, path string) {
	t.Helper()

	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatalf("open process token: %v", err)
	}
	defer func() { _ = tok.Close() }()

	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("get token user: %v", err)
	}
	wantSID := tu.User.Sid.String()

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("get named security info for %s: %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("read security descriptor control for %s: %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s DACL is not protected against inheritance (control=0x%x)", path, ctrl)
	}

	sddl := sd.String()
	wantACE := "(A;;FA;;;" + wantSID + ")"
	if !strings.Contains(sddl, wantACE) {
		t.Fatalf("%s SDDL %q missing owner full-access ACE %q", path, sddl, wantACE)
	}
	if strings.Count(sddl, "(") != 1 {
		t.Fatalf("%s SDDL %q has unexpected extra ACEs (want sole owner ACE)", path, sddl)
	}
}
