package serviceaccount

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Marker struct {
	UID          int
	GID          int
	UserCreated  bool
	GroupCreated bool
}

func MarkerPath(orgName, internalName string) string {
	return filepath.Join("/etc", orgName, "."+internalName+"-service-account")
}

func WriteMarker(path string, marker Marker) error {
	if marker.UID < 1 || marker.GID < 1 {
		return fmt.Errorf("invalid service account identity")
	}
	if !marker.UserCreated && !marker.GroupCreated {
		marker.UserCreated = true
		marker.GroupCreated = true
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create service account marker directory: %w", err)
	}
	if err := validateRootDirectory(directory); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
			return fmt.Errorf("service account marker is not a mode-0600 regular file")
		}
		if err := validateRootFile(info); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect service account marker: %w", err)
	}

	temporary, err := os.CreateTemp(directory, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create service account marker staging file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set service account marker permissions: %w", err)
	}
	content := fmt.Sprintf("version=2\nuid=%d\ngid=%d\nuser_created=%t\ngroup_created=%t\n", marker.UID, marker.GID, marker.UserCreated, marker.GroupCreated)
	if _, err := temporary.WriteString(content); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write service account marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync service account marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close service account marker: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("publish service account marker: %w", err)
	}
	return syncDirectory(directory)
}

func ReadMarker(path string) (Marker, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return Marker{}, false, nil
	}
	if err != nil {
		return Marker{}, false, fmt.Errorf("inspect service account marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return Marker{}, false, fmt.Errorf("service account marker is not a mode-0600 regular file")
	}
	if err := validateRootFile(info); err != nil {
		return Marker{}, false, err
	}
	if err := validateRootDirectory(filepath.Dir(path)); err != nil {
		return Marker{}, false, err
	}

	file, err := os.Open(path)
	if err != nil {
		return Marker{}, false, fmt.Errorf("open service account marker: %w", err)
	}
	defer file.Close()
	values := make(map[string]string, 3)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "=", 2)
		if len(parts) != 2 || parts[0] == "" || values[parts[0]] != "" {
			return Marker{}, false, fmt.Errorf("service account marker is malformed")
		}
		values[parts[0]] = parts[1]
	}
	if err := scanner.Err(); err != nil {
		return Marker{}, false, fmt.Errorf("read service account marker: %w", err)
	}
	version := values["version"]
	if version != "1" && version != "2" {
		return Marker{}, false, fmt.Errorf("service account marker has an unsupported format")
	}
	if (version == "1" && len(values) != 3) || (version == "2" && len(values) != 5) {
		return Marker{}, false, fmt.Errorf("service account marker is malformed")
	}
	uid, err := strconv.Atoi(values["uid"])
	if err != nil || uid < 1 {
		return Marker{}, false, fmt.Errorf("service account marker UID is invalid")
	}
	gid, err := strconv.Atoi(values["gid"])
	if err != nil || gid < 1 {
		return Marker{}, false, fmt.Errorf("service account marker GID is invalid")
	}
	marker := Marker{UID: uid, GID: gid, UserCreated: true, GroupCreated: true}
	if version == "2" {
		userCreated, userErr := strconv.ParseBool(values["user_created"])
		groupCreated, groupErr := strconv.ParseBool(values["group_created"])
		if userErr != nil || groupErr != nil || (!userCreated && !groupCreated) {
			return Marker{}, false, fmt.Errorf("service account ownership flags are invalid")
		}
		marker.UserCreated = userCreated
		marker.GroupCreated = groupCreated
	}
	return marker, true, nil
}

func RemoveMarker(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove service account marker: %w", err)
	}
	return syncDirectory(filepath.Dir(path))
}
