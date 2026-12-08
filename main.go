package main

import (
	"os"
	"runtime/debug"

	"jev-guard/internal/gate"
	"jev-guard/pkg/cli"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func main() {
	configureGC()
	args := os.Args[1:]
	// A hook flag fixes the response protocol before stdin is read, so even
	// an unreadable payload is answered in the form the harness obeys.
	if len(args) == 1 {
		switch args[0] {
		case cli.AntigravityHookFlag:
			os.Exit(gate.ExecuteGate(harness.HarnessAntigravity))
		case cli.CodexHookFlag:
			os.Exit(gate.ExecuteGate(harness.HarnessCodex))
		}
	}
	isTerminal := cli.DefaultIsTerminal()
	runner := cli.NewRunner(os.Stdout, os.Stderr, func() bool { return isTerminal })
	runner.EnsureUserConfig = config.EnsureUserConfig
	runner.Eval = gate.RunEval
	runner.Explain = gate.RunExplain
	action, exitCode := runner.EvaluateArgs(args)
	if action == cli.ActionExecuteGate {
		exitCode = gate.ExecuteGate(harness.HarnessUnknown)
	}
	os.Exit(exitCode)
}

func configureGC() {
	// Each CLI process handles one command or hook before exiting. Keep the
	// memory limit active so large inputs can still trigger a collection.
	const cliMemoryLimit = 128 << 20
	if _, set := os.LookupEnv("GOMEMLIMIT"); !set && debug.SetMemoryLimit(-1) > cliMemoryLimit {
		debug.SetMemoryLimit(cliMemoryLimit)
	}
	if _, set := os.LookupEnv("GOGC"); !set {
		debug.SetGCPercent(-1)
	}
}
