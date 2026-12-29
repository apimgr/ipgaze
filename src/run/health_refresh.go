package run

import "context"

func updateDependencyAndRefreshHealth(ctx context.Context, update func(context.Context) error, refreshHealth func()) error {
	err := update(ctx)
	if refreshHealth != nil {
		refreshHealth()
	}
	return err
}
