package run

import (
	"os/user"
	"strings"
)

func operatorUsername(currentUser func() (*user.User, error)) string {
	current, err := currentUser()
	if err != nil || current == nil {
		return "unknown"
	}
	username := strings.TrimSpace(current.Username)
	if username == "" {
		return "unknown"
	}
	return username
}
