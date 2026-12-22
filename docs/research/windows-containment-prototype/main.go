//go:build windows

// PROTOTYPE, throwaway. Answers https://github.com/ClemensSchartmueller/jev-guard/issues/233. Not production code.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: wc info|run|act|battery|acl-add|acl-remove|acl-snap|acl-diff|mkrepo|latency|asuser|logged ...")
		os.Exit(2)
	}
	if strings.HasPrefix(filepath.Base(os.Args[0]), "prefix") {
		os.Exit(prefixMain(os.Args[1]))
	}
	a := os.Args[2:]
	switch os.Args[1] {
	case "info":
		fmt.Println(hostInfo())
		fmt.Println(tokenInfo())
	case "run":
		os.Exit(runMain(a))
	case "act":
		os.Exit(actMain(a))
	case "hook":
		os.Exit(hookMain(a[0]))
	case "battery":
		os.Exit(batteryMain(a))
	case "acl-add", "acl-remove":
		os.Exit(aclMain(os.Args[1], a))
	case "acl-snap":
		os.Exit(snapMain(a))
	case "acl-diff":
		os.Exit(diffMain(a))
	case "mkrepo":
		os.Exit(mkrepoMain(a))
	case "latency":
		os.Exit(latencyMain(a))
	case "leak":
		os.Exit(leakMain(a))
	case "starts":
		os.Exit(startsMain(a))
	case "asuser":
		os.Exit(asUserMain(a))
	case "logged": // logged <file> <cmd...>
		f, err := os.Create(a[0])
		check(err)
		c := exec.Command(a[1], a[2:]...)
		c.Stdout, c.Stderr = f, f
		err = c.Run()
		fmt.Fprintf(f, "\n[exit %v]\n", err)
		f.Close()
		if err != nil {
			os.Exit(1)
		}
	default:
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FATAL", err)
		os.Exit(97)
	}
}
