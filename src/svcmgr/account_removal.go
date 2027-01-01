package svcmgr

import (
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"

	"github.com/apimgr/ipgaze/src/serviceaccount"
)

type accountIdentity struct {
	uid int
	gid int
	ok  bool
}

type accountLookup func(string) (accountIdentity, accountIdentity, error)
type accountCommand func(string, ...string) error

func lookupSystemAccount(name string) (accountIdentity, accountIdentity, error) {
	var account, group accountIdentity
	u, err := user.Lookup(name)
	if err == nil {
		uid, uidErr := strconv.Atoi(u.Uid)
		gid, gidErr := strconv.Atoi(u.Gid)
		if uidErr != nil || gidErr != nil {
			return account, group, fmt.Errorf("service account identity is invalid")
		}
		account = accountIdentity{uid: uid, gid: gid, ok: true}
	} else {
		var unknown user.UnknownUserError
		if !errors.As(err, &unknown) {
			return account, group, fmt.Errorf("inspect service account: %w", err)
		}
	}
	g, err := user.LookupGroup(name)
	if err == nil {
		gid, parseErr := strconv.Atoi(g.Gid)
		if parseErr != nil {
			return account, group, fmt.Errorf("service group identity is invalid")
		}
		group = accountIdentity{gid: gid, ok: true}
	} else {
		var unknown user.UnknownGroupError
		if !errors.As(err, &unknown) {
			return account, group, fmt.Errorf("inspect service group: %w", err)
		}
	}
	return account, group, nil
}

func runAccountRemovalCommand(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func removeOwnedSystemAccount(markerPath, name, platform string, lookup accountLookup, run accountCommand) error {
	marker, owned, err := serviceaccount.ReadMarker(markerPath)
	if err != nil {
		return fmt.Errorf("read service account ownership marker: %w", err)
	}
	if !owned {
		return nil
	}
	account, group, err := lookup(name)
	if err != nil {
		return err
	}
	if marker.UserCreated && account.ok && (account.uid != marker.UID || account.gid != marker.GID) {
		return fmt.Errorf("service account no longer matches its ownership marker")
	}
	if marker.GroupCreated && group.ok && group.gid != marker.GID {
		return fmt.Errorf("service group no longer matches its ownership marker")
	}
	if marker.UserCreated && account.ok {
		command, args, err := accountRemovalCommand(platform, name, false)
		if err != nil {
			return err
		}
		if err := run(command, args...); err != nil {
			return fmt.Errorf("remove owned service account: %w", err)
		}
	}
	if marker.GroupCreated && group.ok {
		command, args, err := accountRemovalCommand(platform, name, true)
		if err != nil {
			return err
		}
		if err := run(command, args...); err != nil {
			return fmt.Errorf("remove owned service group: %w", err)
		}
	}
	return serviceaccount.RemoveMarker(markerPath)
}

func accountRemovalCommand(platform, name string, group bool) (string, []string, error) {
	switch platform {
	case "darwin":
		kind := "Users"
		if group {
			kind = "Groups"
		}
		return "dscl", []string{".", "-delete", "/" + kind + "/" + name}, nil
	case "linux":
		if group {
			return "groupdel", []string{name}, nil
		}
		return "userdel", []string{name}, nil
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		kind := "userdel"
		if group {
			kind = "groupdel"
		}
		return "pw", []string{kind, name}, nil
	default:
		return "", nil, fmt.Errorf("service account removal is unsupported on %s", platform)
	}
}
