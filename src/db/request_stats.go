package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const requestStatsHourPrefix = "health.request_hour."
const requestStatsTotalKey = "health.requests_total"

// LoadRequestStats returns the persisted total and the retained hourly
// buckets, excluding buckets outside the requested rolling window.
func (s *Store) LoadRequestStats(ctx context.Context, firstHour, lastHour int64) (total int64, buckets map[int64]int64, retErr error) {
	if s == nil {
		return 0, nil, errors.New("db: request stats store is unavailable")
	}
	var totalValue string
	err := s.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, requestStatsTotalKey).Scan(&totalValue)
	total = 0
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, nil, fmt.Errorf("load request stats total: %w", err)
	}
	if err == nil {
		total, err = strconv.ParseInt(totalValue, 10, 64)
		if err != nil || total < 0 {
			return 0, nil, fmt.Errorf("load request stats total: invalid persisted value")
		}
	}

	rows, err := s.QueryContext(ctx, `SELECT key, value FROM server_state WHERE SUBSTR(key, 1, LENGTH(?)) = ?`, requestStatsHourPrefix, requestStatsHourPrefix)
	if err != nil {
		return 0, nil, fmt.Errorf("load request stats buckets: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("close request stats buckets: %w", err)
		}
	}()
	buckets = make(map[int64]int64)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return 0, nil, fmt.Errorf("read request stats bucket: %w", err)
		}
		hour, hourErr := strconv.ParseInt(strings.TrimPrefix(key, requestStatsHourPrefix), 10, 64)
		count, countErr := strconv.ParseInt(value, 10, 64)
		if hourErr != nil || countErr != nil || count < 0 {
			return 0, nil, errors.New("load request stats bucket: invalid persisted value")
		}
		if hour >= firstHour && hour <= lastHour {
			buckets[hour] = count
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("iterate request stats buckets: %w", err)
	}
	return total, buckets, nil
}

// FlushRequestStats atomically adds pending request counts and prunes hourly
// buckets that no longer belong to the rolling 24-hour window.
func (s *Store) FlushRequestStats(ctx context.Context, totalDelta int64, hourly map[int64]int64, firstHour int64) error {
	if s == nil {
		return errors.New("db: request stats store is unavailable")
	}
	if totalDelta < 0 {
		return errors.New("db: request stats total delta must not be negative")
	}
	hours := make([]int64, 0, len(hourly))
	for hour, count := range hourly {
		if count < 0 {
			return errors.New("db: request stats bucket delta must not be negative")
		}
		if count > 0 {
			hours = append(hours, hour)
		}
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	if totalDelta == 0 && len(hours) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		upsert := `INSERT INTO server_state(key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
			ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(server_state.value AS INTEGER) + CAST(excluded.value AS INTEGER) AS TEXT), updated_at = CURRENT_TIMESTAMP`
		if totalDelta > 0 {
			if _, err := tx.ExecContext(ctx, upsert, requestStatsTotalKey, strconv.FormatInt(totalDelta, 10)); err != nil {
				return fmt.Errorf("persist request stats total: %w", err)
			}
		}
		for _, hour := range hours {
			key := requestStatsHourPrefix + strconv.FormatInt(hour, 10)
			if _, err := tx.ExecContext(ctx, upsert, key, strconv.FormatInt(hourly[hour], 10)); err != nil {
				return fmt.Errorf("persist request stats bucket: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_state WHERE SUBSTR(key, 1, LENGTH(?)) = ? AND CAST(SUBSTR(key, LENGTH(?) + 1) AS INTEGER) < ?`, requestStatsHourPrefix, requestStatsHourPrefix, requestStatsHourPrefix, firstHour); err != nil {
			return fmt.Errorf("prune request stats buckets: %w", err)
		}
		return nil
	})
}
