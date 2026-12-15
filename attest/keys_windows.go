//go:build windows

package attest

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ownerOnlyACL is an access list with one entry: full control for the current user. Mode 0600
// does nothing on Windows, where a file otherwise takes its folder's access list.
func ownerOnlyACL() (*windows.ACL, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
		},
	}}, nil)
}

// createOwnerOnly creates path, which must not exist, with the owner-only access list in place
// from the start and nothing inherited from the folder.
func createOwnerOnly(path string) (*os.File, error) {
	fail := func(err error) (*os.File, error) { return nil, &os.PathError{Op: "create", Path: path, Err: err} }
	acl, err := ownerOnlyACL()
	if err != nil {
		return fail(err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return fail(err)
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return fail(err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return fail(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fail(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	// The flags os.OpenFile uses for O_EXCL: never overwrite, and never create through a link.
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, &sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fail(err)
	}
	return os.NewFile(uintptr(h), path), nil
}

// restrictToOwner replaces path's access list with ownerOnlyACL. The list is protected, so
// nothing is inherited from the folder.
func restrictToOwner(path string) error {
	acl, err := ownerOnlyACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
