//go:build !windows

package run

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/serviceaccount"
)

// reservedSystemIDs are well-known UIDs/GIDs used by services across distros,
// per AI.md PART 23 "Reserved/Well-Known UIDs" — never allocated even if free.
var reservedSystemIDs = map[int]bool{
	65534: true,
	999:   true, 998: true, 997: true, 996: true, 995: true,
	994: true, 993: true, 992: true, 991: true, 990: true,
	989: true, 988: true, 987: true, 986: true, 985: true,
	984: true, 983: true, 982: true, 981: true, 980: true,
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

// findAvailableSystemID finds an unused ID where both UID and GID are free
// and not reserved, per AI.md PART 23 "UID/GID Selection Logic" (safe range
// 200-899, searched top-down).
func findAvailableSystemID() (int, error) {
	return findAvailableID(899, 200, reservedSystemIDs, user.LookupId, user.LookupGroupId,
		"no available UID/GID in safe range 200-899")
}

// findAvailableMacOSSystemID uses the narrower system account range specified
// for macOS in AI.md PART 23.
func findAvailableMacOSSystemID() (int, error) {
	return findAvailableID(399, 200, reservedSystemIDs, user.LookupId, user.LookupGroupId,
		"no available UID/GID in macOS safe range 200-399")
}

func findAvailableID(start, minimum int, reserved map[int]bool, lookupUID func(string) (*user.User, error), lookupGID func(string) (*user.Group, error), unavailableMessage string) (int, error) {
	for id := start; id >= minimum; id-- {
		if reserved[id] {
			continue
		}
		if _, err := lookupUID(strconv.Itoa(id)); err == nil {
			continue
		} else if !isUnknownUserID(err) {
			return 0, fmt.Errorf("check UID %d availability: %w", id, err)
		}
		if _, err := lookupGID(strconv.Itoa(id)); err == nil {
			continue
		} else if !isUnknownGroupID(err) {
			return 0, fmt.Errorf("check GID %d availability: %w", id, err)
		}
		return id, nil
	}
	return 0, errors.New(unavailableMessage)
}

func isUnknownUserID(err error) bool {
	var unknown user.UnknownUserIdError
	return errors.As(err, &unknown)
}

func isUnknownGroupID(err error) bool {
	var unknown user.UnknownGroupIdError
	return errors.As(err, &unknown)
}

// ensureSystemUser creates the dedicated {internal_name} system user/group if
// it does not already exist, per AI.md PART 23 "System User Requirements" and
// the Server Startup Sequence step 8a ("Server binary handles user/group
// creation ... during NORMAL STARTUP"). Returns the user's uid/gid either way.
// Must be called while still root.
func ensureSystemUser(username, homeDir string) (uid, gid int, err error) {
	u, lookErr := user.Lookup(username)
	userExists := lookErr == nil
	if !userExists && !isUnknownUser(lookErr) {
		return 0, 0, fmt.Errorf("cannot safely inspect existing account %q: %w", username, lookErr)
	}
	var userUID, userGID int
	if userExists {
		userUID, err = strconv.Atoi(u.Uid)
		if err != nil {
			return 0, 0, fmt.Errorf("existing account %q has an invalid UID", username)
		}
		userGID, err = strconv.Atoi(u.Gid)
		if err != nil {
			return 0, 0, fmt.Errorf("existing account %q has an invalid primary GID", username)
		}
		shell, shellErr := lookupAccountShell(username)
		if shellErr != nil {
			return 0, 0, fmt.Errorf("cannot safely inspect existing account %q shell: %w", username, shellErr)
		}
		if err := validateExistingServiceAccount(username, userUID, userGID, shell); err != nil {
			return 0, 0, err
		}
	}

	g, groupErr := user.LookupGroup(username)
	groupExists := groupErr == nil
	if !groupExists && !isUnknownGroup(groupErr) {
		return 0, 0, fmt.Errorf("cannot safely inspect service group %q: %w", username, groupErr)
	}
	var groupGID int
	if groupExists {
		groupGID, err = strconv.Atoi(g.Gid)
		if err != nil {
			return 0, 0, fmt.Errorf("existing service group %q has an invalid GID", username)
		}
	}
	findID := findAvailableSystemID
	if runtime.GOOS == "darwin" {
		findID = findAvailableMacOSSystemID
	}
	uid, gid, userCreated, groupCreated, err := ensureServiceAccountIdentity(
		username, userExists, userUID, userGID, groupExists, groupGID,
		func(id int) (bool, error) {
			_, lookupErr := user.LookupId(strconv.Itoa(id))
			if lookupErr == nil {
				return false, nil
			}
			if isUnknownUserID(lookupErr) {
				return true, nil
			}
			return false, lookupErr
		},
		func(id int) (bool, error) {
			_, lookupErr := user.LookupGroupId(strconv.Itoa(id))
			if lookupErr == nil {
				return false, nil
			}
			if isUnknownGroupID(lookupErr) {
				return true, nil
			}
			return false, lookupErr
		}, findID,
		func(id int) error { return createServiceGroup(username, id) },
		func(uid, gid int) error { return createServiceUser(username, uid, gid, homeDir) },
		func(id int) error { return createNewSystemAccount(username, id, homeDir) },
	)
	if err != nil {
		return 0, 0, err
	}
	if userCreated || groupCreated {
		markerPath := serviceaccount.MarkerPath("apimgr", username)
		if err := persistCreatedServiceAccount(markerPath, uid, gid, userCreated, groupCreated); err != nil {
			markerErr := fmt.Errorf("record ownership of created service account: %w", err)
			if cleanupErr := deleteCreatedSystemIdentity(username, userCreated, groupCreated); cleanupErr != nil {
				markerErr = errors.Join(markerErr, fmt.Errorf("remove untracked service account: %w", cleanupErr))
			}
			return 0, 0, markerErr
		}
	}
	return uid, gid, nil
}

func isUnknownUser(err error) bool {
	var unknown user.UnknownUserError
	return errors.As(err, &unknown)
}

func isUnknownGroup(err error) bool {
	var unknown user.UnknownGroupError
	return errors.As(err, &unknown)
}

type serviceIDAvailability func(int) (bool, error)
type serviceIDFinder func() (int, error)
type serviceIdentityCreator func(int) error
type serviceUserCreator func(int, int) error

func ensureServiceAccountIdentity(
	name string,
	userExists bool,
	userUID, userGID int,
	groupExists bool,
	groupGID int,
	uidAvailable, gidAvailable serviceIDAvailability,
	findID serviceIDFinder,
	createGroup serviceIdentityCreator,
	createUser serviceUserCreator,
	createPair serviceIdentityCreator,
) (uid, gid int, userCreated, groupCreated bool, err error) {
	if userExists {
		if groupExists {
			return userUID, userGID, false, false, nil
		}
		if !safeServiceID(userGID) {
			return 0, 0, false, false, fmt.Errorf("existing service account %q has primary GID %d that cannot be used for its missing group", name, userGID)
		}
		available, lookupErr := gidAvailable(userGID)
		if lookupErr != nil {
			return 0, 0, false, false, fmt.Errorf("check service group GID %d availability: %w", userGID, lookupErr)
		}
		if !available {
			return 0, 0, false, false, fmt.Errorf("service group %q cannot be created: GID %d is already assigned to another group", name, userGID)
		}
		if err := createGroup(userGID); err != nil {
			return 0, 0, false, false, fmt.Errorf("create missing service group %q at existing account GID %d: %w", name, userGID, err)
		}
		return userUID, userGID, false, true, nil
	}

	if groupExists {
		if !safeServiceID(groupGID) {
			return 0, 0, false, false, fmt.Errorf("existing service group %q has GID %d outside the safe 200-899 range or reserved", name, groupGID)
		}
		available, lookupErr := uidAvailable(groupGID)
		if lookupErr != nil {
			return 0, 0, false, false, fmt.Errorf("check service account UID %d availability: %w", groupGID, lookupErr)
		}
		if !available {
			return 0, 0, false, false, fmt.Errorf("service account %q cannot use existing group GID %d: that UID is already assigned", name, groupGID)
		}
		if err := createUser(groupGID, groupGID); err != nil {
			return 0, 0, false, false, fmt.Errorf("create service account %q in existing group GID %d: %w", name, groupGID, err)
		}
		return groupGID, groupGID, true, false, nil
	}

	id, err := findID()
	if err != nil {
		return 0, 0, false, false, err
	}
	if !safeServiceID(id) {
		return 0, 0, false, false, fmt.Errorf("selected service account ID %d is outside the safe 200-899 range or reserved", id)
	}
	if err := createPair(id); err != nil {
		return 0, 0, false, false, err
	}
	return id, id, true, true, nil
}

func safeServiceID(id int) bool {
	return id >= 200 && id <= 899 && !reservedSystemIDs[id]
}

func createServiceGroup(name string, gid int) error {
	id := strconv.Itoa(gid)
	switch runtime.GOOS {
	case "darwin":
		return runSystemAccountCommands([]systemAccountCommand{
			{args: []string{"dscl", ".", "-create", "/Groups/" + name}, rollback: []string{"dscl", ".", "-delete", "/Groups/" + name}},
			{args: []string{"dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", id}},
			{args: []string{"dscl", ".", "-create", "/Groups/" + name, "Password", "*"}},
		})
	case "freebsd":
		return runSystemAccountCommands([]systemAccountCommand{{args: []string{"pw", "groupadd", "-n", name, "-g", id}}})
	default:
		if _, err := exec.LookPath("groupadd"); err == nil {
			return runSystemAccountCommands([]systemAccountCommand{{args: []string{"groupadd", "--system", "--gid", id, name}}})
		}
		if _, err := exec.LookPath("addgroup"); err == nil {
			return runSystemAccountCommands([]systemAccountCommand{{args: []string{"addgroup", "-S", "-g", id, name}}})
		}
		return fmt.Errorf("no group management tool found (groupadd or addgroup)")
	}
}

func createServiceUser(name string, uid, gid int, homeDir string) error {
	uidText, gidText := strconv.Itoa(uid), strconv.Itoa(gid)
	gecos := name + " service account"
	switch runtime.GOOS {
	case "darwin":
		commands := [][]string{
			{"dscl", ".", "-create", "/Users/" + name},
			{"dscl", ".", "-create", "/Users/" + name, "UniqueID", uidText},
			{"dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", gidText},
			{"dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
			{"dscl", ".", "-create", "/Users/" + name, "RealName", gecos},
			{"dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", homeDir},
			{"dscl", ".", "-create", "/Users/" + name, "Password", "*"},
			{"dscl", ".", "-create", "/Users/" + name, "IsHidden", "1"},
		}
		accountCommands := make([]systemAccountCommand, 0, len(commands))
		for index, args := range commands {
			command := systemAccountCommand{args: args}
			if index == 0 {
				command.rollback = []string{"dscl", ".", "-delete", "/Users/" + name}
			}
			accountCommands = append(accountCommands, command)
		}
		return runSystemAccountCommands(accountCommands)
	case "freebsd":
		return runSystemAccountCommands([]systemAccountCommand{{args: []string{"pw", "useradd", "-n", name, "-u", uidText, "-g", gidText, "-d", homeDir, "-s", "/usr/sbin/nologin", "-c", gecos}, rollback: []string{"pw", "userdel", "-n", name}}})
	default:
		if _, err := exec.LookPath("useradd"); err == nil {
			return runSystemAccountCommands([]systemAccountCommand{{args: []string{"useradd", "--system", "--uid", uidText, "--gid", gidText, "--home-dir", homeDir, "--no-create-home", "--shell", "/sbin/nologin", "--comment", gecos, name}, rollback: []string{"userdel", name}}})
		}
		if _, err := exec.LookPath("adduser"); err == nil {
			return runSystemAccountCommands([]systemAccountCommand{{args: append([]string{"adduser"}, busyBoxAddUserArgs(uid, name, homeDir)...), rollback: []string{"deluser", name}}})
		}
		return fmt.Errorf("no user management tool found (useradd or adduser)")
	}
}

func createNewSystemAccount(name string, id int, homeDir string) error {
	if runtime.GOOS == "darwin" {
		return createMacOSServiceUser(name, id, homeDir)
	}
	if runtime.GOOS == "freebsd" {
		return createFreeBSDServiceUser(name, id, homeDir)
	}
	if _, err := exec.LookPath("groupadd"); err == nil {
		return runSystemAccountCommands([]systemAccountCommand{
			{args: []string{"groupadd", "--system", "--gid", strconv.Itoa(id), name}, rollback: []string{"groupdel", name}},
			{args: []string{"useradd", "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", homeDir, "--no-create-home", "--shell", "/sbin/nologin", "--comment", name + " service account", name}, rollback: []string{"userdel", name}},
		})
	}
	if _, err := exec.LookPath("addgroup"); err == nil {
		return runSystemAccountCommands([]systemAccountCommand{
			{args: []string{"addgroup", "-S", "-g", strconv.Itoa(id), name}, rollback: []string{"delgroup", name}},
			{args: append([]string{"adduser"}, busyBoxAddUserArgs(id, name, homeDir)...), rollback: []string{"deluser", name}},
		})
	}
	return fmt.Errorf("no user management tool found (groupadd/useradd or addgroup/adduser)")
}

func deleteCreatedSystemIdentity(username string, userCreated, groupCreated bool) error {
	var commands []systemAccountCommand
	switch runtime.GOOS {
	case "darwin":
		if userCreated {
			commands = append(commands, systemAccountCommand{args: []string{"dscl", ".", "-delete", "/Users/" + username}})
		}
		if groupCreated {
			commands = append(commands, systemAccountCommand{args: []string{"dscl", ".", "-delete", "/Groups/" + username}})
		}
	case "freebsd":
		if userCreated {
			commands = append(commands, systemAccountCommand{args: []string{"pw", "userdel", "-n", username}})
		}
		if groupCreated {
			commands = append(commands, systemAccountCommand{args: []string{"pw", "groupdel", "-n", username}})
		}
	default:
		if _, err := exec.LookPath("userdel"); err == nil {
			if userCreated {
				commands = append(commands, systemAccountCommand{args: []string{"userdel", username}})
			}
			if groupCreated {
				commands = append(commands, systemAccountCommand{args: []string{"groupdel", username}})
			}
		} else {
			if userCreated {
				commands = append(commands, systemAccountCommand{args: []string{"deluser", username}})
			}
			if groupCreated {
				commands = append(commands, systemAccountCommand{args: []string{"delgroup", username}})
			}
		}
	}
	return runSystemAccountCommands(commands)
}

func busyBoxAddUserArgs(id int, username, homeDir string) []string {
	return []string{"-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", username,
		"-h", homeDir, "-s", "/sbin/nologin", "-g", username + " service account", username}
}

func persistCreatedServiceAccount(markerPath string, uid, gid int, userCreated, groupCreated bool) error {
	return serviceaccount.WriteMarker(markerPath, serviceaccount.Marker{
		UID: uid, GID: gid, UserCreated: userCreated, GroupCreated: groupCreated,
	})
}

func validateExistingServiceAccount(username string, uid, gid int, shell string) error {
	if uid < 1 || uid > 999 {
		return fmt.Errorf("existing account %q conflicts: UID %d is outside the system-account range 1-999", username, uid)
	}
	if gid < 1 || gid > 999 {
		return fmt.Errorf("existing account %q conflicts: primary GID %d is outside the system-account range 1-999", username, gid)
	}
	baseShell := filepath.Base(strings.TrimSpace(shell))
	if baseShell != "nologin" && baseShell != "false" {
		return fmt.Errorf("existing account %q conflicts: shell %q is a login shell", username, shell)
	}
	return nil
}

func lookupAccountShell(username string) (string, error) {
	switch runtime.GOOS {
	case "linux":
		contents, err := os.ReadFile("/etc/passwd")
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(contents), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) == 7 && fields[0] == username {
				return fields[6], nil
			}
		}
		return "", fmt.Errorf("account record not found in /etc/passwd")
	case "darwin":
		out, err := exec.Command("dscl", ".", "-read", "/Users/"+username, "UserShell").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) != 2 || fields[0] != "UserShell:" {
			return "", fmt.Errorf("unexpected dscl UserShell response")
		}
		return fields[1], nil
	case "freebsd":
		out, err := exec.Command("pw", "usershow", username, "-7").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Split(strings.TrimSpace(string(out)), ":")
		if len(fields) < 10 || fields[0] != username {
			return "", fmt.Errorf("unexpected pw usershow response")
		}
		return fields[len(fields)-1], nil
	default:
		return "", fmt.Errorf("account shell inspection is unsupported on %s", runtime.GOOS)
	}
}

type systemAccountCommand struct {
	args     []string
	rollback []string
}

func runSystemAccountCommands(commands []systemAccountCommand) error {
	return runSystemAccountCommandsWith(commands, func(args ...string) ([]byte, error) {
		return exec.Command(args[0], args[1:]...).CombinedOutput()
	})
}

func runSystemAccountCommandsWith(commands []systemAccountCommand, run func(...string) ([]byte, error)) error {
	var rollbacks [][]string
	for _, command := range commands {
		output, err := run(command.args...)
		if err == nil {
			if len(command.rollback) > 0 {
				rollbacks = append(rollbacks, command.rollback)
			}
			continue
		}
		failure := fmt.Errorf("%s: %w: %s", command.args[0], err, strings.TrimSpace(string(output)))
		for index := len(rollbacks) - 1; index >= 0; index-- {
			rollbackOutput, rollbackErr := run(rollbacks[index]...)
			if rollbackErr != nil {
				failure = errors.Join(failure, fmt.Errorf("rollback %s: %w: %s", rollbacks[index][0], rollbackErr, strings.TrimSpace(string(rollbackOutput))))
			}
		}
		return failure
	}
	return nil
}

func createMacOSServiceUser(name string, id int, homeDir string) error {
	idText := strconv.Itoa(id)
	commands := [][]string{
		{"dscl", ".", "-create", "/Groups/" + name},
		{"dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", idText},
		{"dscl", ".", "-create", "/Groups/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name},
		{"dscl", ".", "-create", "/Users/" + name, "UniqueID", idText},
		{"dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", idText},
		{"dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", "/Users/" + name, "RealName", name + " service account"},
		{"dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", homeDir},
		{"dscl", ".", "-create", "/Users/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name, "IsHidden", "1"},
	}
	accountCommands := make([]systemAccountCommand, 0, len(commands))
	for index, args := range commands {
		command := systemAccountCommand{args: args}
		switch index {
		case 0:
			command.rollback = []string{"dscl", ".", "-delete", "/Groups/" + name}
		case 3:
			command.rollback = []string{"dscl", ".", "-delete", "/Users/" + name}
		}
		accountCommands = append(accountCommands, command)
	}
	return runSystemAccountCommands(accountCommands)
}

func createFreeBSDServiceUser(name string, id int, homeDir string) error {
	idText := strconv.Itoa(id)
	gecos := name + " service account"
	commands := []systemAccountCommand{
		{args: []string{"pw", "groupadd", "-n", name, "-g", idText}, rollback: []string{"pw", "groupdel", "-n", name}},
		{args: []string{"pw", "useradd", "-n", name, "-u", idText, "-g", idText, "-d", homeDir, "-s", "/usr/sbin/nologin", "-c", gecos}, rollback: []string{"pw", "userdel", "-n", name}},
	}
	return runSystemAccountCommands(commands)
}

// chownRecursive sets ownership on path and everything beneath it, per AI.md
// PART 23 Server Startup Sequence step 8c. The app path itself may be a link;
// links found inside the resolved tree are never followed.
func chownRecursive(path string, uid, gid int) error {
	if path == "" {
		return nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve ownership target %s: %w", path, err)
	}
	return filepath.WalkDir(target, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("read ownership for %s", p)
		}
		if int(stat.Uid) == uid && int(stat.Gid) == gid {
			return nil
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return err
		}
		log.Printf("INFO: repaired ownership %s from %d:%d to %d:%d", p, stat.Uid, stat.Gid, uid, gid)
		return nil
	})
}

// chownDirectory repairs ownership on one app directory without walking its
// contents. Backup storage may be a mount containing operator-owned archives.
func chownDirectory(path string, uid, gid int) error {
	if path == "" {
		return nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve ownership target %s: %w", path, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("backup path target %s is not a directory", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read ownership for %s", target)
	}
	if int(stat.Uid) == uid && int(stat.Gid) == gid {
		return nil
	}
	if err := os.Chown(target, uid, gid); err != nil {
		return err
	}
	log.Printf("INFO: repaired ownership %s from %d:%d to %d:%d", target, stat.Uid, stat.Gid, uid, gid)
	return nil
}

// isElevated returns true if the process is running as root (Unix).
func isElevated() bool {
	return os.Geteuid() == 0
}

// canEscalate checks if the current user can escalate privileges (Unix).
// Checks for passwordless sudo first, then group membership.
func canEscalate() bool {
	cmd := exec.Command("sudo", "-n", "true")
	if cmd.Run() == nil {
		return true
	}

	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		u, err := user.Current()
		if err == nil {
			groups, groupErr := u.GroupIds()
			if groupErr == nil {
				for _, gid := range groups {
					g, lookupErr := user.LookupGroupId(gid)
					if lookupErr == nil && (g.Name == "sudo" || g.Name == "wheel" || g.Name == "admin") {
						return true
					}
				}
			}
		}
	}

	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" || runtime.GOOS == "netbsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "dragonfly" {
		if doasCanEscalate() {
			return true
		}
	}

	env := display.DetectDisplayEnv()
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("pkexec"); err == nil && env.HasDisplay && !env.IsSSH && !env.IsMosh {
			return true
		}
	}
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("osascript"); err == nil && env.HasDisplay && !env.IsSSH && !env.IsMosh {
			return true
		}
	}
	return false
}

func doasCanEscalate() bool {
	if _, err := exec.LookPath("doas"); err != nil {
		return false
	}
	if exec.Command("doas", "-n", "true").Run() == nil {
		return true
	}
	return exec.Command("doas", "-C", "/etc/doas.conf", "true").Run() == nil
}

// escalationMethods returns the ordered list of escalation mechanisms to try
// for the current GOOS, per AI.md PART 23 "Escalation Detection by OS".
func escalationMethods() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"sudo", "osascript"}
	case "freebsd", "netbsd", "openbsd", "dragonfly":
		return []string{"doas", "sudo", "su"}
	default:
		// Linux tries detected mechanisms before the interactive su fallback.
		return []string{"sudo", "doas", "pkexec", "su"}
	}
}

// buildElevationCmd constructs the *exec.Cmd for the given escalation
// mechanism re-executing the current process with args.
func buildElevationCmd(method string, args []string) *exec.Cmd {
	switch method {
	case "su":
		// su re-executes the command through the target user's shell, so the
		// argv must be joined into a single shell-quoted command string.
		return exec.Command("su", "-c", shellJoin(args))
	case "osascript":
		script := fmt.Sprintf("do shell script %s with administrator privileges", osaQuote(shellJoin(args)))
		return exec.Command("osascript", "-e", script)
	default:
		// sudo, pkexec, doas all accept the target command as argv directly.
		elevatedArgs := append([]string{}, args...)
		return exec.Command(method, elevatedArgs...)
	}
}

// shellJoin quotes each argument for safe inclusion in a POSIX shell command
// string, as required by su -c.
func shellJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

// osaQuote quotes a string for embedding as an AppleScript string literal.
func osaQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

// execElevated re-executes the current process with elevated privileges
// (Unix). It walks the OS-specific fallback chain from AI.md PART 23,
// trying each mechanism in order and falling through when a mechanism is
// unavailable (exec.LookPath fails) or the attempt itself fails.
func execElevated(args []string) error {
	methods := escalationMethods()
	var attempted []string
	var lastErr error

	for _, method := range methods {
		if method == "su" && !display.DetectDisplayEnv().IsTerminal {
			continue
		}
		if _, err := exec.LookPath(method); err != nil {
			continue
		}
		attempted = append(attempted, method)

		cmd := buildElevationCmd(method, args)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			lastErr = fmt.Errorf("%s: %w", method, err)
			continue
		}
		return nil
	}

	if len(attempted) == 0 {
		return fmt.Errorf("no privilege escalation method available (tried: %s)", strings.Join(methods, ", "))
	}
	return fmt.Errorf("privilege escalation failed via all available methods (%s): %w", strings.Join(attempted, ", "), lastErr)
}

// dropPrivileges drops root privileges and switches to the named system user.
// Must be called after binding privileged ports and before any other work.
func dropPrivileges(username string) error {
	u, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("user %s not found: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("invalid uid %s: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("invalid gid %s: %w", u.Gid, err)
	}
	// Clear supplementary groups before dropping uid/gid — otherwise any
	// groups inherited from the root process (e.g. "root", "docker") stay
	// attached to the service-account process after the drop. Must run
	// while still privileged: only root can call setgroups(2).
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if os.Geteuid() == 0 {
		return fmt.Errorf("privilege drop failed: still running as root")
	}
	return nil
}
