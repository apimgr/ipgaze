package db

import (
	"testing"
	"time"
)

func TestMigrationWriteTimeoutMatchesSpecForEveryDriver(t *testing.T) {
	for _, store := range []*Store{{}, {remoteDB: true}} {
		if got := store.databaseWriteTimeout(); got != 5*time.Minute {
			t.Errorf("databaseWriteTimeout() = %s, want 5m", got)
		}
	}
}
