package config

import (
	"fmt"
	"os"
	"path/filepath"
)

func absoluteAndRealDirectory(path string) (abs, real string, err error) {
	abs, err = filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	real, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", "", err
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("%q is not a directory", abs)
	}
	return abs, real, nil
}

// checkMCPConfigLayers walks the physical chain and any additional layers named
// by cwd's spelling. The caller verifies canonical containment and the roots.
func checkMCPConfigLayers(cwd, realCwd, root, realRoot, uncertain string, concern func(string) string) string {
	rel, _ := pathWithinRoot(realRoot, realCwd)
	for {
		if reason := concern(filepath.Join(realRoot, rel)); reason != "" {
			return reason
		}
		if rel == "." {
			break
		}
		rel = filepath.Dir(rel)
	}
	if cwd == realCwd {
		return ""
	}
	// An alias can reach the same root from outside its lexical path. Walk
	// that spelling as long as its layers resolve inside the verified root.
	_, hasSpelledRoot := pathWithinRoot(root, cwd)
	reachedRoot := false
	for dir := cwd; ; dir = filepath.Dir(dir) {
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return uncertain
		}
		rel, within := pathWithinRoot(realRoot, resolved)
		if !within {
			if reachedRoot && !hasSpelledRoot {
				return ""
			}
			return uncertain
		}
		reachedRoot = reachedRoot || rel == "."
		if reason := concern(dir); reason != "" {
			return reason
		}
		if spelledRel, _ := pathWithinRoot(root, dir); spelledRel == "." {
			return ""
		}
		if filepath.Dir(dir) == dir {
			return uncertain
		}
	}
}
