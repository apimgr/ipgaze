package db

import (
	"context"
	"testing"
	"time"
)

func TestUpdateCheckStateUpsertsSuccessfulResult(t *testing.T) {
	store := openMemDB(t)
	if err := EnsureSchema(store); err != nil {
		t.Fatalf("EnsureSchema(): %v", err)
	}
	checkedAt := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	first := UpdateCheckState{Channel: "stable", CurrentVersion: "1.0.0", LatestVersion: "1.1.0", Available: true, CheckedAt: checkedAt}
	if err := SaveUpdateCheckState(context.Background(), store, first); err != nil {
		t.Fatalf("SaveUpdateCheckState(first): %v", err)
	}
	second := UpdateCheckState{Channel: "beta", CurrentVersion: "1.0.0", LatestVersion: "1.0.0", Available: false, CheckedAt: checkedAt.Add(time.Hour)}
	if err := SaveUpdateCheckState(context.Background(), store, second); err != nil {
		t.Fatalf("SaveUpdateCheckState(second): %v", err)
	}
	got, err := LoadUpdateCheckState(context.Background(), func(ctx context.Context, query string, args ...any) RowScanner {
		return store.Read(ctx).QueryRowContext(ctx, query, args...)
	})
	if err != nil {
		t.Fatalf("LoadUpdateCheckState(): %v", err)
	}
	if got != second {
		t.Fatalf("state = %+v, want %+v", got, second)
	}
}

func TestSaveUpdateCheckStateRejectsIncompleteResult(t *testing.T) {
	if err := SaveUpdateCheckState(context.Background(), openMemDB(t), UpdateCheckState{}); err == nil {
		t.Fatal("SaveUpdateCheckState accepted an incomplete result")
	}
}
