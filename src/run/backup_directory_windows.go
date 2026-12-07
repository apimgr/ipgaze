//go:build windows

package run

import "os"

func backupDirectoryOwner(os.FileInfo) string {
	return "Windows ACL-managed"
}
