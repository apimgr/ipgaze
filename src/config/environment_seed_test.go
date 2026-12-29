package config

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestSeedFirstRunEnvironmentWarnsAndKeepsDefaultForInvalidI2P(t *testing.T) {
	t.Setenv("I2P_ENABLED", "not-a-boolean")
	previousLogger := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previousLogger)

	cfg := DefaultConfig()
	want := cfg.Server.I2P.Enabled
	seedFirstRunEnvironment(cfg)
	if cfg.Server.I2P.Enabled != want {
		t.Fatalf("invalid I2P_ENABLED changed default from %t to %t", want, cfg.Server.I2P.Enabled)
	}
	if got := strings.Count(logs.String(), "setting=I2P_ENABLED"); got != 1 {
		t.Fatalf("I2P_ENABLED warning count = %d, want 1; logs=%q", got, logs.String())
	}
}
