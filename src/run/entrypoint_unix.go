//go:build !windows

package run

import "context"

func runPlatform(ctx context.Context, cfg *ServerRuntimeConfig) error {
	return runMain(ctx, cfg)
}
