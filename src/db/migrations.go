package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type migrationStep struct {
	version string
	apply   func(context.Context, *sql.Tx) error
}

var migrationSteps = []migrationStep{}

// RunMigrations applies the ordered project migration list after schema setup.
func RunMigrations(ctx context.Context, store *Store, installedVersion string) (string, error) {
	return runMigrationSteps(ctx, store, installedVersion, migrationSteps)
}

func runMigrationSteps(ctx context.Context, store *Store, installedVersion string, steps []migrationStep) (string, error) {
	if len(steps) == 0 {
		return installedVersion, nil
	}
	if store == nil {
		return installedVersion, errors.New("db: migration runner requires an open database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	previous := ""
	for _, step := range steps {
		if len(step.version) != 12 || !allMigrationVersionDigits(step.version) {
			return installedVersion, fmt.Errorf("db: invalid migration specification version %q", step.version)
		}
		if previous != "" && step.version <= previous {
			return installedVersion, fmt.Errorf("db: migration versions are not strictly ordered at %q", step.version)
		}
		if step.apply == nil {
			return installedVersion, fmt.Errorf("db: migration %s has no step", step.version)
		}
		previous = step.version
		if step.version <= installedVersion {
			continue
		}
		if err := store.writeWithDatabaseTimeout(ctx, func(tx *sql.Tx) error {
			if err := step.apply(ctx, tx); err != nil {
				return fmt.Errorf("apply migration %s: %w", step.version, err)
			}
			result, err := tx.ExecContext(ctx, `UPDATE server_state SET value = ? WHERE key = ?`, step.version, "server.spec_version")
			if err != nil {
				return fmt.Errorf("update migration version %s: %w", step.version, err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("check migration version %s update: %w", step.version, err)
			}
			if changed == 0 {
				if _, err := tx.ExecContext(ctx, `INSERT INTO server_state (key, value) VALUES (?, ?)`, "server.spec_version", step.version); err != nil {
					return fmt.Errorf("insert migration version %s: %w", step.version, err)
				}
			}
			return nil
		}); err != nil {
			return installedVersion, err
		}
		installedVersion = step.version
	}
	return installedVersion, nil
}

func allMigrationVersionDigits(version string) bool {
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}
