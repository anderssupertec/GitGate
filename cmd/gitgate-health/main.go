package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/health"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Printf("GitGateHealth: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("gitgate-health", flag.ContinueOnError)

	configPath := flags.String(
		"config",
		"gitgate.yaml",
		"path to GitGate YAML configuration",
	)

	maxAge := flags.Duration(
		"max-age",
		0,
		"maximum allowed heartbeat age; defaults to three polling intervals",
	)

	if err := flags.Parse(args); err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	if *maxAge < 0 {
		return fmt.Errorf("maximum heartbeat age must not be negative")
	}

	allowedAge := *maxAge
	if allowedAge == 0 {
		allowedAge = 3 * cfg.PollInterval
	}

	report, checkErr := health.CheckGitGate(
		cfg.StatePath,
		time.Now().UTC(),
		allowedAge,
	)

	fmt.Printf("GitGate health: %s\n", report.State)
	fmt.Printf("Reason: %s\n", report.Reason)

	if report.Heartbeat.PID > 0 {
		fmt.Printf("PID: %d\n", report.Heartbeat.PID)
	}

	if report.ProcessChecked {
		fmt.Printf("Process exists: %t\n", report.ProcessExists)
	}

	if report.ProcessIdentityChecked {
		fmt.Printf(
			"Process identity matches: %t\n",
			report.ProcessIdentityMatches,
		)
	}

	if checkErr != nil {
		return checkErr
	}

	if report.State != health.StateHealthy {
		return fmt.Errorf("GitGate is not healthy")
	}

	return nil
}
