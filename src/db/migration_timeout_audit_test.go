package db

import (
	"testing"
	"time"
)

func TestMigrationWriteTimeoutMatchesSpecForEveryDriver(t *testing.T) {
	for _, store := range []*Store{{}, {remoteDB: true}} {
		if got := store.migrationWriteTimeout(); got != 5*time.Minute {
			t.Errorf("migrationWriteTimeout() = %s, want 5m", got)
		}
	}
}
