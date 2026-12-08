package main

import (
	"fmt"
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
	if len(args) > 0 || isTerminal {
		if err := config.EnsureUserConfig(); err != nil {
			fmt.Fprintf(os.Stderr, "jev-guard: cannot initialize user config: %v\n", err)
			if len(args) > 0 {
				os.Exit(2)
			}
		}
	}
	runner := cli.NewRunner(os.Stdout, os.Stderr, func() bool { return isTerminal })
	runner.Eval = gate.RunEval
	runner.Explain = gate.RunExplain
	action, exitCode := runner.EvaluateArgs(args)
	if action == cli.ActionExecuteGate {
		exitCode = gate.ExecuteGate(harness.HarnessUnknown)
	}
	os.Exit(exitCode)
}
