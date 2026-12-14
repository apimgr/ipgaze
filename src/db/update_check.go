package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/config"
)

// UpdateCheckState is the last successfully persisted release-channel check.
type UpdateCheckState struct {
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

// ReadOnlyHandle opens the configured database without applying schema changes.
func ReadOnlyHandle(cfg *config.DatabaseConfig, dbDir string) (*sql.DB, error) {
	if cfg == nil {
		return nil, errors.New("db: missing database configuration")
	}
	var handle *sql.DB
	var err error
	switch cfg.NormalizedDriver() {
	case "sqlite":
		dsn, dsnErr := sqliteDataSourceName(cfg.URL, dbDir)
		if dsnErr != nil {
			return nil, dsnErr
		}
		if dsn == ":memory:" || strings.Contains(dsn, "mode=memory") {
			return nil, errors.New("db: in-memory database has no persisted status")
		}
		parsed, parseErr := url.Parse(dsn)
		if parseErr != nil {
			return nil, fmt.Errorf("db: parse SQLite path: %w", parseErr)
		}
		if parsed.Scheme != "file" {
			parsed = &url.URL{Scheme: "file", Path: filepath.ToSlash(dsn)}
		}
		query := parsed.Query()
		query.Set("mode", "ro")
		parsed.RawQuery = query.Encode()
		handle, err = sql.Open("sqlite", parsed.String())
	case "libsql":
		handle, err = OpenLibSQL(cfg.URL, cfg.Token)
	case "postgres", "mysql", "mssql":
		handle, err = openRemoteDatabase(cfg)
	default:
		return nil, fmt.Errorf("db: unsupported driver %q", cfg.NormalizedDriver())
	}
	if err != nil {
		return nil, err
	}
	applyPool(handle, cfg.Pool, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("db: status connection: %w", err)
	}
	return handle, nil
}

// SaveUpdateCheckState upserts only successful checks; callers must not call it on failure.
func SaveUpdateCheckState(ctx context.Context, store *Store, state UpdateCheckState) error {
	if store == nil {
		return errors.New("db: missing store for update-check state")
	}
	if state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return errors.New("db: incomplete update-check state")
	}
	_, err := store.ExecContext(ctx, `INSERT INTO update_check_state
		(id, channel, current_version, latest_version, available, checked_at)
		VALUES ('server', ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,
		current_version=excluded.current_version, latest_version=excluded.latest_version,
		available=excluded.available, checked_at=excluded.checked_at`,
		state.Channel, state.CurrentVersion, state.LatestVersion, boolToInt(state.Available), state.CheckedAt.UTC().Unix())
	return err
}

// RowScanner is the part of sql.Row needed by state-loading helpers.
type RowScanner interface {
	Scan(...any) error
}

// LoadUpdateCheckState reads the last successful state, returning sql.ErrNoRows when absent.
func LoadUpdateCheckState(ctx context.Context, queryRow func(context.Context, string, ...any) RowScanner) (UpdateCheckState, error) {
	var state UpdateCheckState
	var available int
	var checkedAt int64
	err := queryRow(ctx, `SELECT channel, current_version, latest_version, available, checked_at
		FROM update_check_state WHERE id = 'server'`).Scan(&state.Channel, &state.CurrentVersion,
		&state.LatestVersion, &available, &checkedAt)
	if err != nil {
		return UpdateCheckState{}, err
	}
	state.Available = available != 0
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return state, nil
}
