//go:build windows

package store_test

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func canonicalOwnerFullAccessACE(t *testing.T, rawSID string) string {
	t.Helper()
	refSD, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;" + rawSID + ")")
	if err != nil {
		t.Fatalf("build reference SDDL for SID %s: %v", rawSID, err)
	}
	refSDDL := refSD.String()
	aceIdx := strings.IndexByte(refSDDL, '(')
	if aceIdx < 0 {
		t.Fatalf("reference SDDL %q missing ACE clause", refSDDL)
	}
	return refSDDL[aceIdx:]
}

func isSoleOwnerACE(sddl, wantACE string) bool {
	return strings.Contains(sddl, wantACE) && strings.Count(sddl, "(") == 1
}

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
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("read DACL for %s: %v", path, err)
	}
	if dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("%s DACL has unexpected ACE count (dacl=%v)", path, dacl)
	}

	sddl := sd.String()
	wantACE := canonicalOwnerFullAccessACE(t, tu.User.Sid.String())
	if !isSoleOwnerACE(sddl, wantACE) {
		t.Fatalf("%s SDDL %q does not match sole owner full-access ACE %q", path, sddl, wantACE)
	}
}

func TestWindowsOwnerACECanonicalizesWellKnownSID(t *testing.T) {
	wantACE := canonicalOwnerFullAccessACE(t, "S-1-5-18")
	if wantACE != "(A;;FA;;;SY)" {
		t.Fatalf("canonicalOwnerFullAccessACE(S-1-5-18) = %q, want %q", wantACE, "(A;;FA;;;SY)")
	}
	if !isSoleOwnerACE("D:PAI(A;;FA;;;SY)", wantACE) {
		t.Fatalf("expected protected SYSTEM SDDL to pass sole-owner check")
	}
	if isSoleOwnerACE("D:PAI(A;;FA;;;SY)(A;;FR;;;WD)", wantACE) {
		t.Fatalf("expected two-ACE SDDL to fail sole-owner check")
	}
	if isSoleOwnerACE("D:PAI(A;;FA;;;BA)", wantACE) {
		t.Fatalf("expected wrong-SID SDDL to fail sole-owner check")
	}
}
