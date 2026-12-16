//go:build windows

package attest

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// restrictToOwner leaves one access entry, for the current user, and inherits nothing. Tested on
// an ordinary file: the function does not care what the file holds.
func TestRestrictToOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restrictToOwner(p); err != nil {
		t.Fatal(err)
	}
	wantOwnerOnly(t, p)
}

// createOwnerOnly's file has that access list before anyone can write to it or call
// restrictToOwner, and an existing file is refused, not replaced.
func TestCreateOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file.txt")
	f, err := createOwnerOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	wantOwnerOnly(t, p)
	if _, err := createOwnerOnly(p); !errors.Is(err, os.ErrExist) {
		t.Fatalf("creating an existing file: %v, want ErrExist", err)
	}
}

func wantOwnerOnly(t *testing.T, p string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the access list still inherits from the folder")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no access list: %v", err)
	}
	if dacl.AceCount != 1 {
		t.Fatalf("%d access entries, want 1", dacl.AceCount)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !sid.Equals(user.User.Sid) {
		t.Errorf("the entry is for %s, not the current user %s", sid, user.User.Sid)
	}
	// The owner can still read and write it.
	if err := os.WriteFile(p, []byte("y"), 0o600); err != nil {
		t.Fatalf("owner cannot write: %v", err)
	}
}
