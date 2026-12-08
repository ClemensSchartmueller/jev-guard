package main

import (
	"os"

	"jev-guard/internal/gate"
	"jev-guard/pkg/cli"
	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
)

func main() {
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
