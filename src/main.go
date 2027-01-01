package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/run"
)

func main() {
	run.ConfigureBuildInfo(Version, CommitID, BuildDate, BuildEpoch, OfficialSite, ipgaze_SPEC_VERSION, AppReset, AppResetCutoff, AppResetBaseCutoff, AppResetFloor)
	flag.CommandLine = newCommandFlagSet(filepath.Base(os.Args[0]))
	run.RegisterFlags(flag.CommandLine)
	args := os.Args[1:]
	if run.HandleCommandHelp(args, filepath.Base(os.Args[0])) {
		return
	}
	args = run.RewriteBareUpdateArgs(args)
	args, err := run.ExtractMaintenanceBackupModifiers(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, usageErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err))
		os.Exit(2)
	}
	if err := flag.CommandLine.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, usageErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err))
		os.Exit(2)
	}
	if color := run.ColorMode(); !run.ValidColorMode(color) {
		fmt.Fprintln(os.Stderr, usageHintMessage(
			run.OutputLanguage(), filepath.Base(os.Args[0]),
			i18n.TranslateFormat(run.OutputLanguage(), "cli.color_invalid", "value", color),
		))
		os.Exit(2)
	}
	if run.HandleEarlyFlags(filepath.Base(os.Args[0])) {
		return
	}
	cfg, err := run.BuildConfig()
	if err != nil {
		if code := run.ResolveExitCode(err, 78); code != 78 {
			fmt.Fprintln(os.Stderr, runtimeErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err.Error()))
			os.Exit(code)
		}
		fmt.Fprintln(os.Stderr, configurationErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err.Error()))
		os.Exit(78)
	}
	// Copy linker-provided values into the runtime config before startup.
	cfg.Version = Version
	cfg.CommitID = CommitID
	cfg.BuildDate = BuildDate
	cfg.BuildEpoch = BuildEpoch
	cfg.OfficialSite = OfficialSite
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := run.RunIPGazeServer(ctx, cfg); err != nil {
		if run.ResolveExitCode(err, 1) == 2 {
			fmt.Fprintln(os.Stderr, usageErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err))
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, runtimeErrorMessage(run.OutputLanguage(), filepath.Base(os.Args[0]), err.Error()))
		os.Exit(run.ResolveExitCode(err, 1))
	}
}

func newCommandFlagSet(binary string) *flag.FlagSet {
	flags := flag.NewFlagSet(binary, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func usageErrorMessage(language, binary string, err error) string {
	return usageHintMessage(language, binary, i18n.TranslateFormat(language, "cli.error_invalid_command", "error", err.Error()))
}

func usageHintMessage(language, binary, message string) string {
	return message + "\n" + i18n.TranslateFormat(language, "cli.usage_hint", "binary", binary)
}

func runtimeErrorMessage(language, binary, message string) string {
	return i18n.TranslateFormat(language, "cli.error_runtime", "binary", binary, "error", message)
}

func configurationErrorMessage(language, binary, message string) string {
	return i18n.TranslateFormat(language, "cli.error_load_configuration", "binary", binary, "error", message)
}
