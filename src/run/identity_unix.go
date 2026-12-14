//go:build !windows

package run

import (
	"os"
	"os/user"
	"strconv"
)

func effectiveProcessIdentity() (string, string) {
	uid := os.Geteuid()
	gid := os.Getegid()
	username := userNameForID(uid)
	groupname := groupNameForID(gid)
	return username, groupname
}

func userNameForID(uid int) string {
	if account, err := user.LookupId(strconv.Itoa(uid)); err == nil && account.Username != "" {
		return account.Username
	}
	return strconv.Itoa(uid)
}

func groupNameForID(gid int) string {
	if group, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil && group.Name != "" {
		return group.Name
	}
	return strconv.Itoa(gid)
}
