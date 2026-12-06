//go:build windows

package paths

// RepairModes leaves general Windows ACLs inherited. Private paths use the
// protected ACL enforcement in EnforcePrivate.
func RepairModes(Directories, bool) error { return nil }
