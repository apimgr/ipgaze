package run

import (
	"context"
	"errors"
	"testing"
)

func TestUpdateDependencyAndRefreshHealthAlwaysRefreshes(t *testing.T) {
	updateErr := errors.New("source refresh failed")
	for _, test := range []struct {
		name      string
		updateErr error
	}{
		{name: "success"},
		{name: "failure", updateErr: updateErr},
	} {
		t.Run(test.name, func(t *testing.T) {
			refreshed := false
			gotErr := updateDependencyAndRefreshHealth(context.Background(), func(context.Context) error {
				return test.updateErr
			}, func() { refreshed = true })
			if !refreshed {
				t.Fatal("health registry was not refreshed after the dependency update")
			}
			if !errors.Is(gotErr, test.updateErr) {
				t.Fatalf("update error = %v, want %v", gotErr, test.updateErr)
			}
		})
	}
}
