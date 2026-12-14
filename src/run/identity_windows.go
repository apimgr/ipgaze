//go:build windows

package run

import "os/user"

func effectiveProcessIdentity() (string, string) {
	account, err := user.Current()
	if err != nil {
		return "unknown", ""
	}
	return account.Username, ""
}
