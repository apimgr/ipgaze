//go:build !windows

package run

import (
	"fmt"
	"os"
	"syscall"
)

func backupDirectoryOwner(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "unknown"
	}
	return fmt.Sprintf("%d:%d", stat.Uid, stat.Gid)
}
