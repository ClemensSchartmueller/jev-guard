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
	// Each CLI process handles one command or hook before exiting. Keep the
	// memory limit active so large inputs can still trigger a collection.
	const cliMemoryLimit = 128 << 20
	if debug.SetMemoryLimit(-1) > cliMemoryLimit {
		debug.SetMemoryLimit(cliMemoryLimit)
	}
	debug.SetGCPercent(-1)
	args := os.Args[1:]
	if len(args) == 1 && args[0] == cli.AntigravityHookFlag {
		os.Exit(gate.ExecuteGate(harness.HarnessAntigravity))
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
