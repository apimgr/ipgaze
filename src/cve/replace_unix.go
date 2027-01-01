//go:build !windows

package cve

import "os"

func replaceFeedFile(sourcePath, destinationPath string) error {
	return os.Rename(sourcePath, destinationPath)
}
