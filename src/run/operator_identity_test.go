package run

import (
	"errors"
	"os/user"
	"testing"
)

func TestOperatorUsernameUsesOSAccount(t *testing.T) {
	got := operatorUsername(func() (*user.User, error) {
		return &user.User{Username: "operator"}, nil
	})
	if got != "operator" {
		t.Fatalf("operatorUsername() = %q, want operator", got)
	}
}

func TestOperatorUsernameUsesSafeFallbackWhenUnavailable(t *testing.T) {
	lookups := []func() (*user.User, error){
		func() (*user.User, error) { return nil, errors.New("lookup failed") },
		func() (*user.User, error) { return nil, nil },
		func() (*user.User, error) { return &user.User{}, nil },
	}
	for i, lookup := range lookups {
		if got := operatorUsername(lookup); got != "unknown" {
			t.Errorf("case %d: operatorUsername() = %q, want unknown", i, got)
		}
	}
}
