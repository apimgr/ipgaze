package cache

import (
	"context"
	"testing"
	"time"
)

type reloadableTestCache struct {
	value  []byte
	closed bool
}

func (c *reloadableTestCache) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), c.value...), nil
}
func (c *reloadableTestCache) Set(_ context.Context, _ string, value []byte, _ time.Duration) error {
	c.value = append([]byte(nil), value...)
	return nil
}
func (*reloadableTestCache) Delete(context.Context, string) error { return nil }
func (*reloadableTestCache) Flush(context.Context) error          { return nil }
func (*reloadableTestCache) Ping(context.Context) error           { return nil }
func (c *reloadableTestCache) Close() error                       { c.closed = true; return nil }

func TestReloadableReplaceClosesPreviousBackend(t *testing.T) {
	previous := &reloadableTestCache{}
	active := &reloadableTestCache{}
	reloadable := NewReloadable(previous)
	if err := reloadable.Replace(active); err != nil {
		t.Fatalf("Replace() error = %v", err)
	}
	if !previous.closed {
		t.Fatal("Replace() did not close the previous backend")
	}
	if err := reloadable.Set(context.Background(), "key", []byte("active"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	got, err := reloadable.Get(context.Background(), "key")
	if err != nil || string(got) != "active" {
		t.Fatalf("Get() = %q, %v; want active, nil", got, err)
	}
	if active.closed {
		t.Fatal("active backend was unexpectedly closed")
	}
}
