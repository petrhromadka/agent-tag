//go:build windows

package policy

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Well-known administrator-level SIDs. These may own the object and may hold
// modifying rights on it.
var adminSIDStrings = []string{
	"S-1-5-18",     // NT AUTHORITY\SYSTEM (LocalSystem)
	"S-1-5-32-544", // BUILTIN\Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // NT SERVICE\TrustedInstaller
}

// Placeholder SIDs that have no effect on the object itself: CREATOR OWNER
// and CREATOR GROUP only get substituted into inherited ACEs on children.
var ignoredSIDStrings = []string{"S-1-3-0", "S-1-3-1"}

// Rights that let an account modify the object (or, for directories, its
// contents) or change who may.
const modifyMask = windows.FILE_WRITE_DATA | // also FILE_ADD_FILE
	windows.FILE_APPEND_DATA | // also FILE_ADD_SUBDIRECTORY
	windows.FILE_WRITE_EA |
	0x40 | // FILE_DELETE_CHILD
	windows.FILE_WRITE_ATTRIBUTES |
	windows.DELETE |
	windows.WRITE_DAC |
	windows.WRITE_OWNER |
	windows.GENERIC_WRITE |
	windows.GENERIC_ALL

func parseSIDs(list []string) []*windows.SID {
	out := make([]*windows.SID, 0, len(list))
	for _, s := range list {
		sid, err := windows.StringToSid(s)
		if err != nil {
			panic("policy: bad built-in SID " + s + ": " + err.Error())
		}
		out = append(out, sid)
	}
	return out
}

func sidIn(sid *windows.SID, set []*windows.SID) bool {
	for _, s := range set {
		if sid.Equals(s) {
			return true
		}
	}
	return false
}

func describeSID(sid *windows.SID) string {
	str := sid.String()
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		return str
	}
	if domain != "" {
		account = domain + `\` + account
	}
	return fmt.Sprintf("%s (%s)", account, str)
}

// checkSecure returns nil when path (a directory or a regular file) is owned
// by an administrator account (SYSTEM, BUILTIN\Administrators or
// TrustedInstaller) and no other account is granted a modifying right by its
// DACL. Reparse points (symlinks, junctions) are errors; links are not followed.
//
// Note: folders created under %ProgramData% inherit an ACL that lets
// BUILTIN\Users create files, so an administrator must tighten the ACL of the
// policy directory (for example by disabling inheritance and removing Users)
// before it will pass this check.
//
// Access-denied ACEs and all other ACE types are ignored: they can only remove
// rights from an account, never add any, so a check that every grant is held
// by administrators is sufficient (ignoring denies is conservative).
func checkSecure(path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a reparse point (symbolic link or junction)", path)
	}

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading security descriptor: %w", path, err)
	}

	admins := parseSIDs(adminSIDStrings)
	ignored := parseSIDs(ignoredSIDStrings)

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%s: cannot determine owner: %w", path, err)
	}
	if owner == nil {
		return fmt.Errorf("%s: cannot determine owner: the security descriptor has none", path)
	}
	if !sidIn(owner, admins) {
		return fmt.Errorf("%s is owned by %s, not an administrator account", path, describeSID(owner))
	}

	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return fmt.Errorf("%s: reading DACL: %w", path, err)
	}
	if err != nil || dacl == nil {
		return fmt.Errorf("%s has no DACL, so everyone has full access", path)
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: reading ACE %d: %w", path, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if uint32(ace.Mask)&modifyMask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // the SID of an ACE starts at SidStart; the Windows API gives no other way to read it
		if sidIn(sid, admins) || sidIn(sid, ignored) {
			continue
		}
		return fmt.Errorf("%s is writable by %s", path, describeSID(sid))
	}
	return nil
}
