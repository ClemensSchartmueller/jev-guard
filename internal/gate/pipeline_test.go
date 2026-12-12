package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

func TestRunGate_PipelineRawSyntax(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	const pipeline = "cat notes.txt|wc -l"
	g.requireLocalAllow("pipeline-syntax", "\tcat\tnotes.txt\t|\twc\t-l\t")
	for _, command := range []string{
		pipeline + "\n", "\r" + pipeline, pipeline + "\u00a0",
		`cat "café.txt"|wc -l`, `cat "one,two.txt"|wc -l`,
	} {
		g.requireJudged("pipeline-syntax", command)
	}
}

func TestRunGate_PipelineCutValues(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	g.requireLocalAllow("pipeline-cut", `cat notes.txt|cut -d= -f -3 --output-delimiter " "`)
}

func TestRunGate_PipelineStageBoundaries(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	const produce = "cat notes.txt"
	for _, command := range []string{
		produce + `|grep "ordinary text"|wc -l`,
		produce + `|sort|uniq|wc -l`,
	} {
		g.requireLocalAllow("pipeline-boundaries", command)
	}
	for _, command := range []string{
		produce + `|grep "ordinary`,
		produce + `|grep 'ordinary|wc -l'`,
		produce + `|sort|uniq|sort|wc -l`,
		produce + `||wc -l`,
		produce + `|&wc -l`,
	} {
		g.requireJudged("pipeline-boundaries", command)
	}
}

func TestRunGate_TrustedShellQuotesMustSpanWholeArguments(t *testing.T) {
	g := newInspectionGate(t)
	t.Setenv("GREP_OPTIONS", "")
	t.Setenv("RIPGREP_CONFIG_PATH", "")

	const producer = "cat notes.txt | "
	const counter = " | wc -l"
	const note = "notes.txt"
	for _, command := range []string{
		`cat "notes.txt"`,
		`git diff -- "notes.txt"`,
		`echo "two words"`,
		producer + `grep "two words"` + counter,
	} {
		g.requireLocalAllow("whole-argument", command)
	}

	for _, quote := range []string{
		`"first"second`, `first"second"`, `""second`, `"first""second"`, `'first'second`,
		`''second`, `first\ "second"`,
	} {
		g.requireJudged("whole-argument", "echo "+quote)
		g.requireJudged("whole-argument", "echo "+quote+counter)
		g.requireJudged("whole-argument", producer+"grep "+quote)
	}

	const joinedPath = `"notes".txt`
	for _, prefix := range []string{"cat ", "head ", "git diff -- ", "ls "} {
		g.requireJudged("whole-argument", prefix+joinedPath)
		g.requireJudged("whole-argument", prefix+joinedPath+counter)
	}
	const revision = `"HEAD"`
	for _, prefix := range []string{"git show ", "git log ", "git diff ", "git log -1 "} {
		for _, option := range []string{"--output=" + note, "--ext-diff", "-p", "--"} {
			g.requireJudged("whole-argument", prefix+revision+option)
		}
	}
	g.requireJudged("whole-argument", `ls "src"-R`)
	g.cfg.TrustedCommands = append(g.cfg.TrustedCommands, "printf")
	g.requireJudged("whole-argument", "printf "+joinedPath)

	for _, stage := range []string{
		`rg "-ea"` + note + ` "-eb"ordinary`,
		`uniq "-c"di "-u"cd`,
		`grep "a"src/main.go`, `rg "a"src/main.go`,
		`grep "-ea"` + note, `grep "--regexp="` + note,
		`cut "--output-delimiter="` + note + ` -f 1`,
		`grep "a"` + note, `grep "a"-i`, `grep ""` + note,
		`head "-2"0`, `tail "-n1"2`, `wc "-l"w`, `sort "-r"n`,
	} {
		g.requireJudged("whole-argument", producer+stage)
	}
	// A quoted word starting with a dash is an option for POSIX programs but a
	// positional argument for PowerShell cmdlets.
	for _, command := range []string{
		`cat "-n" -eA Ignore`, `cat '-n' -en utf8`, `cat "--number" -en utf8`, `cat "-n" -s x`,
		`grep "-i" ordinary notes.txt`,
	} {
		g.requireJudged("quoted-dash", command)
		g.requireJudged("quoted-dash", command+counter)
	}
	for _, argument := range []string{
		`"notes.txt"ordinary`, `"src/part"../notes.txt`, `"notes.txt"@label`,
	} {
		g.requireJudged("whole-argument", "cat "+argument)
		g.requireJudged("whole-argument", "cat "+argument+counter)
	}
}

func TestRunGate_PipelineFilterEnvironment(t *testing.T) {
	g := newInspectionGate(t)
	t.Setenv("RIPGREP_CONFIG_PATH", filepath.Join(g.ws, "rg.conf"))
	const pipeline = "cat notes.txt|rg "
	g.requireJudged("pipeline-filter", pipeline+"ordinary")
	g.requireLocalAllow("pipeline-filter", pipeline+"--no-config ordinary")
}

func TestRunGate_PipelineGrepOptions(t *testing.T) {
	g := newInspectionGate(t)
	const pipeline = "cat notes.txt|"
	t.Setenv("GREP_OPTIONS", "")
	g.requireLocalAllow("grep-options", pipeline+"grep ordinary")
	t.Setenv("GREP_OPTIONS", "--ignore-case")
	g.requireJudged("grep-options", pipeline+"grep ordinary")
	g.requireLocalAllow("grep-options", pipeline+"wc -l")
}

func TestRunGate_PipelineChecksWholeStageArgumentsForSensitiveFiles(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	g.cfg.SensitiveFiles = append(g.cfg.SensitiveFiles, "private ??")
	const command = `cat notes.txt|grep "private 42"`
	if code, out, judged := g.run("pipeline-sensitive", command); code != 2 || judged || !strings.Contains(out, "sensitive file") {
		t.Errorf("want a local sensitive-file hold, got exit %d, judged %t: %s", code, judged, out)
	}
}

func TestRunGate_PipelineUsesOnlyBuiltInProducers(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	const custom = "printf ordinary"
	g.cfg.TrustedCommands = append(g.cfg.TrustedCommands, custom)
	g.requireLocalAllow("pipeline-producer", custom)
	g.requireJudged("pipeline-producer", custom+"|wc -l")
	g.requireJudged("pipeline-producer", "CAT notes.txt|wc -l")
	g.requireJudged("pipeline-producer", "cat linked|wc -l")
}

func TestRunGate_PipelineKeepsFastpathSettingAndTaint(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	const protected = "cat CLAUDE.md|wc -l"
	const ordinary = "cat notes.txt|wc -l"
	g.requireLocalAllow("clean", protected)
	if err := session.MarkTainted(g.sessionID("tainted"), "WebFetch", time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, out, judged := g.run("tainted", protected); code != 2 || judged || !strings.Contains(out, "session tainted by WebFetch") {
		t.Errorf("want a local taint hold, got exit %d, judged %t: %s", code, judged, out)
	}
	g.requireLocalAllow("tainted", ordinary)
	g.cfg = withFastpath(g.cfg, false)
	g.requireJudged("clean", ordinary)
}

func TestRunGate_PipelineAcrossHarnesses(t *testing.T) {
	t.Parallel()
	g := newInspectionGate(t)
	const command = "cat notes.txt|grep ordinary|wc -l"
	for _, tc := range []struct {
		name    string
		payload map[string]interface{}
		want    string
		silent  bool // the ALLOW reply is exit 0 with no output
	}{
		{"Claude Code", map[string]interface{}{
			"hook_event_name": "PreToolUse", "cwd": g.ws, "tool_name": "Bash",
			"tool_input": map[string]interface{}{"command": command},
		}, `"permissionDecision":"allow"`, false},
		{"Codex", map[string]interface{}{
			"hook_event_name": "PreToolUse", "cwd": g.ws, "tool_name": "exec_command", "turn_id": "turn-1",
			"tool_input": map[string]interface{}{"cmd": command},
		}, "", true},
		{"Antigravity", antigravityCall(g.ws, "run_command", map[string]interface{}{"CommandLine": command}), `"decision":"allow"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			before := g.judged.Load()
			code := runGate(context.Background(), harness.HarnessUnknown, g.gateOpts(),
				hookStreams{bytes.NewReader(input), &stdout, &stderr})
			replied := strings.Contains(stdout.String(), tc.want)
			if tc.silent {
				replied = stdout.Len() == 0
			}
			if code != 0 || !replied || g.judged.Load() != before {
				t.Errorf("want local allow, got exit %d: %s%s", code, &stdout, &stderr)
			}
		})
	}
}
