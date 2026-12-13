package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/session"
)

type evalOptions struct {
	cmd, tool, target, payloadFile, cwd string
	offline, explain, asJSON            bool
	intent                              string
}

// evalReport is the machine-readable result of `jev-guard eval --json`.
type evalReport struct {
	Decision              string               `json:"decision,omitempty"`
	Reason                string               `json:"reason,omitempty"`
	Source                string               `json:"source,omitempty"`
	Confidence            float64              `json:"confidence,omitempty"`
	WouldSendToJudge      bool                 `json:"would_send_to_typesafe"`
	Offline               bool                 `json:"offline"`
	Mode                  string               `json:"mode"`
	UserConfigPath        string               `json:"user_config_path"`
	ProjectConfigPath     string               `json:"project_config_path,omitempty"`
	ProjectConfigTrusted  bool                 `json:"project_config_trusted"`
	ModeSource            string               `json:"mode_source"`
	SensitiveFilesSource  string               `json:"sensitive_files_source"`
	TrustedCommandsSource string               `json:"trusted_commands_source"`
	SensitiveFilesCount   int                  `json:"sensitive_files_count"`
	TrustedCommandsCount  int                  `json:"trusted_commands_count"`
	Diagnostics           []string             `json:"config_diagnostics,omitempty"`
	Harness               string               `json:"harness"`
	ToolName              string               `json:"tool_name"`
	Command               string               `json:"command,omitempty"`
	TargetPath            string               `json:"target_path,omitempty"`
	Cwd                   string               `json:"cwd,omitempty"`
	WorkspaceRoots        []string             `json:"workspace_roots,omitempty"`
	MCP                   *harness.MCPMetadata `json:"mcp,omitempty"`
	// MCPPolicyRule and MCPPolicyAction name the user MCP policy rule for an MCP call;
	// MCPPolicyNote records an allow rule that matched a call not eligible to skip the judge.
	MCPPolicyRule    string `json:"mcp_policy_rule,omitempty"`
	MCPPolicyAction  string `json:"mcp_policy_action,omitempty"`
	MCPPolicyNote    string `json:"mcp_policy_note,omitempty"`
	BoundaryStatus   string `json:"boundary_status"`
	Contained        *bool  `json:"boundary_contained"`
	TamperingDenied  bool   `json:"tampering_denied"`
	FastpathRan      bool   `json:"fastpath_ran"`
	FastpathDecision string `json:"fastpath_decision,omitempty"`
	FastpathReason   string `json:"fastpath_reason,omitempty"`
	TypeSafeRan      bool   `json:"typesafe_ran"`
	JudgmentCacheHit bool   `json:"judgment_cache_hit,omitempty"`
	Judgments        any    `json:"typesafe_judgments,omitempty"`
	TypeSafeModel    string `json:"typesafe_model,omitempty"`
	TypeSafeError    string `json:"typesafe_error,omitempty"`
	HarnessOutput    string `json:"harness_output,omitempty"`
	HookExitCode     *int   `json:"hook_exit_code,omitempty"`
	Intent           string `json:"intent,omitempty"`
	IntentApplied    bool   `json:"intent_applied"`
	IntentNote       string `json:"intent_note,omitempty"`
	// AntigravityTranscriptIntent reports the opt-in. eval itself never reads the transcript.
	AntigravityTranscriptIntent bool `json:"antigravity_transcript_intent"`
}

// evalRunOptions carries per-invocation dependencies for runEval and runExplain.
// Production RunEval and RunExplain pass the zero value, which loads configuration
// from the real OS account profile.
type evalRunOptions struct {
	loadConfig func(*harness.NormalizedToolCall) *config.Config
}

var errEvalUsage = errors.New("usage error")

// Boundary stage outcomes reported as boundary_status in --json and in --explain.
const (
	boundaryStatusSkipped   = "skipped"
	boundaryStatusNoTarget  = "no_target"
	boundaryStatusNoRoot    = "no_workspace_root"
	boundaryStatusContained = "contained"
	boundaryStatusEscaped   = "escaped"
)

func boundaryStatus(call *harness.NormalizedToolCall, t *gateTrace) string {
	switch {
	case !t.BoundaryRan:
		return boundaryStatusSkipped
	case !t.Contained && call.NoWorkspaceRoot:
		return boundaryStatusNoRoot
	case !t.Contained:
		return boundaryStatusEscaped
	case call.NoWorkspaceRoot || len(call.Targets()) == 0:
		return boundaryStatusNoTarget
	default:
		return boundaryStatusContained
	}
}

func parseEvalArgs(args []string) (*evalOptions, error) {
	o := &evalOptions{}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		if strings.HasPrefix(name, "--") && seen[name] {
			return nil, fmt.Errorf("%w: flag %s given more than once", errEvalUsage, name)
		}
		seen[name] = true
		str := func() (string, error) {
			if hasVal {
				if strings.TrimSpace(val) == "" {
					return "", fmt.Errorf("%w: flag %s requires a non-empty value", errEvalUsage, name)
				}
				return val, nil
			}
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") || strings.TrimSpace(args[i+1]) == "" {
				return "", fmt.Errorf("%w: flag %s requires a value", errEvalUsage, name)
			}
			i++
			return args[i], nil
		}
		boolean := func() (bool, error) {
			if !hasVal {
				return true, nil
			}
			value, err := strconv.ParseBool(val)
			if err != nil {
				return false, fmt.Errorf("%w: flag %s requires a boolean value", errEvalUsage, name)
			}
			return value, nil
		}
		var err error
		switch name {
		case "--cmd":
			o.cmd, err = str()
		case "--tool":
			o.tool, err = str()
		case "--target":
			o.target, err = str()
		case "--payload":
			o.payloadFile, err = str()
		case "--cwd":
			o.cwd, err = str()
		case "--intent":
			o.intent, err = str()
		case "--offline":
			o.offline, err = boolean()
		case "--explain":
			o.explain, err = boolean()
		case "--json":
			o.asJSON, err = boolean()
		default:
			return nil, fmt.Errorf("%w: unrecognized argument %s", errEvalUsage, a)
		}
		if err != nil {
			return nil, err
		}
	}
	modes := 0
	if o.cmd != "" {
		modes++
	}
	if o.tool != "" || o.target != "" {
		modes++
		if o.tool == "" || o.target == "" {
			return nil, fmt.Errorf("%w: --tool and --target must be used together", errEvalUsage)
		}
	}
	if o.payloadFile != "" {
		modes++
	}
	if modes != 1 {
		return nil, fmt.Errorf("%w: specify exactly one of --cmd, --tool with --target, or --payload", errEvalUsage)
	}
	return o, nil
}

func synthesizePayload(o *evalOptions, cwd string) ([]byte, error) {
	payload := map[string]interface{}{"cwd": cwd}
	if o.cmd != "" {
		payload["tool_name"] = "Bash"
		payload["tool_input"] = map[string]interface{}{"command": o.cmd}
	} else {
		// Use the tool's canonical path argument so path verification matches a real hook payload.
		key, known := singleTargetFileTools[o.tool]
		if !known {
			key = "file_path"
			switch strings.ToLower(o.tool) {
			case "glob", "grep", "ls":
				key = "path"
			}
		}
		payload["tool_name"] = o.tool
		payload["tool_input"] = map[string]interface{}{key: o.target}
	}
	return json.Marshal(payload)
}

// RunEval implements `jev-guard eval`. It never writes session state or audit entries.
// It returns 0 whenever evaluation succeeded (regardless of decision) and 2 on usage errors.
func RunEval(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runEval(args, stdin, stdout, stderr, evalRunOptions{})
}

func runEval(args []string, stdin io.Reader, stdout, stderr io.Writer, runOpts evalRunOptions) int {
	o, err := parseEvalArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "jev-guard eval: %v\n", err)
		fmt.Fprintln(stderr, "Usage: jev-guard eval (--cmd CMD | --tool NAME --target PATH | --payload FILE) [--cwd DIR] [--intent TEXT] [--offline] [--explain] [--json]")
		return 2
	}
	return evaluate(o, stdin, stdout, stderr, runOpts)
}

// RunExplain implements `jev-guard explain`, shorthand for `jev-guard eval --explain`.
func RunExplain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runExplain(args, stdin, stdout, stderr, evalRunOptions{})
}

func runExplain(args []string, stdin io.Reader, stdout, stderr io.Writer, runOpts evalRunOptions) int {
	o, err := parseEvalArgs(args)
	for _, a := range args {
		if name, _, _ := strings.Cut(a, "="); err == nil && (name == "--json" || name == "--explain") {
			err = fmt.Errorf("%w: explain always prints the stage breakdown and does not accept %s; use eval --json for machine-readable output", errEvalUsage, name)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "jev-guard explain: %v\n", err)
		fmt.Fprintln(stderr, "Usage: jev-guard explain (--cmd CMD | --tool NAME --target PATH | --payload FILE) [--cwd DIR] [--intent TEXT] [--offline]")
		return 2
	}
	o.explain = true
	return evaluate(o, stdin, stdout, stderr, runOpts)
}

func evaluate(o *evalOptions, stdin io.Reader, stdout, stderr io.Writer, runOpts evalRunOptions) int {
	var err error

	var raw []byte
	if o.payloadFile != "" {
		if o.payloadFile == "-" {
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(o.payloadFile)
		}
		if err != nil {
			fmt.Fprintf(stderr, "jev-guard eval: cannot read payload: %v\n", err)
			return 2
		}
	} else {
		cwd := o.cwd
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
		if raw, err = synthesizePayload(o, cwd); err != nil {
			fmt.Fprintf(stderr, "jev-guard eval: %v\n", err)
			return 2
		}
	}

	call, err := harness.ParsePayload(raw)
	if err != nil {
		fmt.Fprintf(stderr, "jev-guard eval: invalid payload: %v\n", err)
		return 2
	}
	if o.cwd != "" && o.payloadFile != "" {
		// The user's --cwd stands in for the directory the harness reports.
		call.Cwd, call.BoundaryCwd, call.AgentCwd = o.cwd, o.cwd, false
		call.NoWorkspaceRoot = false
	}

	// One path resolution budget for the whole evaluation, as in the hook (runGate).
	cfg := defaultConfigLoader(runOpts.loadConfig)(call)
	e := &fastpath.Evaluation{Paths: &boundary.PathLookups{Scope: boundary.NewScope()}}
	tampering := checkGateTampering(e, call, cfg)
	intent := applyEvalIntent(call, cfg, o.intent)
	var trace *gateTrace
	// Anti-tampering outranks the aborted-session hold, as in the hook.
	if intent.Aborted && !fastpath.IsTamperingDenial(tampering) {
		trace = &gateTrace{Final: applyAuditMode(abortedSessionResult(), cfg.Mode)}
	} else {
		trace = traceAfterTampering(context.Background(), call, cfg, o.offline, tampering, e)
	}
	if trace.CacheWarning != "" {
		fmt.Fprintf(stderr, "jev-guard eval: warning: %s\n", trace.CacheWarning)
	}
	rep := buildEvalReport(call, cfg, trace, o.offline)
	rep.Intent, rep.IntentApplied, rep.IntentNote = o.intent, intent.Applied, intent.Note

	switch {
	case o.asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	case o.explain:
		printExplain(stdout, call, cfg, trace, rep, intent)
	default:
		fmt.Fprintln(stdout, summaryLine(rep))
	}
	return 0
}

// evalIntent describes how a simulated user prompt was applied to an eval run.
type evalIntent struct {
	Applied bool
	Aborted bool
	Note    string
}

// applyEvalIntent mirrors the hook's session handling without touching the session cache:
// it sets call.UserIntent, or reports the abort path when the prompt is a stop/cancel.
func applyEvalIntent(call *harness.NormalizedToolCall, cfg *config.Config, text string) evalIntent {
	if strings.TrimSpace(text) == "" {
		return evalIntent{}
	}
	if !cfg.IsContextAwarenessEnabled() {
		return evalIntent{Note: "ignored: context_awareness_enabled is false in config"}
	}
	if session.IsNegativeIntent(text) {
		return evalIntent{Applied: true, Aborted: true, Note: "negative intent (abort/stop): the hook would hold the action as an aborted session"}
	}
	call.UserIntent = text
	return evalIntent{Applied: true, Note: "set as the user intent for this call"}
}

func buildEvalReport(call *harness.NormalizedToolCall, cfg *config.Config, t *gateTrace, offline bool) *evalReport {
	rep := &evalReport{
		Offline:                     offline,
		Mode:                        cfg.Mode,
		UserConfigPath:              cfg.UserConfigPath,
		ModeSource:                  cfg.Sources["mode"],
		SensitiveFilesSource:        cfg.Sources["sensitive_files"],
		TrustedCommandsSource:       cfg.Sources["trusted_commands"],
		SensitiveFilesCount:         len(cfg.SensitiveFiles),
		TrustedCommandsCount:        len(cfg.TrustedCommands),
		Diagnostics:                 cfg.Diagnostics,
		Harness:                     string(call.Harness),
		ToolName:                    call.ToolName,
		Command:                     call.Command,
		TargetPath:                  call.TargetPath,
		Cwd:                         call.Cwd,
		WorkspaceRoots:              call.WorkspaceRoots,
		MCP:                         call.MCP.Metadata(),
		TamperingDenied:             fastpath.IsTamperingDenial(t.Tampering),
		FastpathRan:                 t.FastpathRan,
		TypeSafeRan:                 t.SemanticRan,
		JudgmentCacheHit:            t.CacheHit,
		WouldSendToJudge:            t.WouldSendToJudge,
		BoundaryStatus:              boundaryStatus(call, t),
		AntigravityTranscriptIntent: cfg.IsAntigravityTranscriptIntentEnabled(),
		MCPPolicyRule:               t.MCPRule.Name,
		MCPPolicyAction:             string(t.MCPRule.Action),
		MCPPolicyNote:               t.MCPPolicyNote,
	}
	if t.BoundaryRan {
		rep.Contained = &t.Contained
	}
	if cfg.ProjectConfig != nil {
		rep.ProjectConfigPath = cfg.ProjectConfig.ConfigPath
		rep.ProjectConfigTrusted = cfg.ProjectConfig.Trusted
	}
	if t.Judgments != nil {
		rep.Judgments = t.Judgments
		rep.TypeSafeModel = t.JudgedModel()
	}
	if t.Fastpath != nil {
		rep.FastpathDecision = string(t.Fastpath.Decision)
		rep.FastpathReason = t.Fastpath.Reason
	}
	if t.EvalErr != nil {
		rep.TypeSafeError = t.EvalErr.Error()
	}
	if t.Final != nil {
		rep.Decision = string(t.Final.Decision)
		rep.Reason = t.Final.Reason
		rep.Source = t.Final.Source
		rep.Confidence = t.Final.Confidence
		if code, out, err := harness.FormatResponseForCall(call, *t.Final); err == nil {
			rep.HarnessOutput = string(out)
			rep.HookExitCode = &code
		}
	}
	return rep
}

func onOff(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}

func summaryLine(rep *evalReport) string {
	if rep.Decision == "" {
		return "no fastpath verdict: would be sent to TypeSafe (skipped, --offline)"
	}
	return fmt.Sprintf("%s: %s (source: %s)", strings.ToUpper(rep.Decision), rep.Reason, rep.Source)
}

func printExplain(w io.Writer, call *harness.NormalizedToolCall, cfg *config.Config, t *gateTrace, rep *evalReport, in evalIntent) {
	step := 0
	hdr := func(name string) {
		step++
		fmt.Fprintf(w, "[%d] %s\n", step, name)
	}
	hdr("Config")
	fmt.Fprintf(w, "    user config: %s\n", cfg.UserConfigPath)
	if rep.ProjectConfigPath != "" {
		fmt.Fprintf(w, "    project config: %s (trusted: %t, applied)\n", rep.ProjectConfigPath, rep.ProjectConfigTrusted)
	} else {
		fmt.Fprintln(w, "    project config: none applied")
	}
	fmt.Fprintf(w, "    mode:        %s (%s)\n", cfg.Mode, cfg.Sources["mode"])
	fmt.Fprintf(w, "    fastpath:    %t\n", cfg.IsFastpathEnabled())
	fmt.Fprintf(w, "    sensitive files: %d patterns (%s)\n", rep.SensitiveFilesCount, rep.SensitiveFilesSource)
	fmt.Fprintf(w, "    trusted commands: %d prefixes (%s)\n", rep.TrustedCommandsCount, rep.TrustedCommandsSource)
	for _, d := range cfg.Diagnostics {
		fmt.Fprintf(w, "    note:        %s\n", d)
	}
	hdr("Normalized tool call")
	fmt.Fprintf(w, "    harness: %s\n    tool:    %s\n    command: %s\n    target:  %s\n    cwd:     %s\n",
		call.Harness, call.ToolName, call.Command, call.TargetPath, call.Cwd)
	if len(call.AdditionalTargets) > 0 {
		fmt.Fprintf(w, "    additional targets: %q\n", call.AdditionalTargets)
	}
	if len(call.WorkspaceRoots) > 0 {
		fmt.Fprintf(w, "    roots:   %s\n", strings.Join(call.WorkspaceRoots, ", "))
	}
	if m := call.MCP; m != nil {
		fmt.Fprintf(w, "    mcp:     client %s, %s, identity verified: %t", m.Client, m.Kind, m.IdentityVerified)
		if m.IdentityVerified {
			fmt.Fprintf(w, ", server %q, tool %q", m.Server, m.Tool)
		}
		fmt.Fprintln(w)
		// A terminal verdict before the policy stage leaves the rule unset.
		switch {
		case t.MCPRule.Name != "":
			fmt.Fprintf(w, "    mcp policy: %s = %s (%s)\n", t.MCPRule.Name, t.MCPRule.Action, cfg.Sources["mcp"])
		case t.Tampering != nil:
			fmt.Fprintln(w, "    mcp policy: not reached (anti-tampering denied the call first)")
		case in.Aborted:
			fmt.Fprintln(w, "    mcp policy: not reached (the session is held as aborted first)")
		default:
			fmt.Fprintln(w, "    mcp policy: not reached")
		}
		if t.MCPPolicyNote != "" {
			fmt.Fprintf(w, "    mcp policy note: %s\n", t.MCPPolicyNote)
		}
	}
	hdr("Intent")
	switch {
	case rep.Intent == "":
		fmt.Fprintln(w, "    none (no --intent given)")
	case in.Applied:
		fmt.Fprintf(w, "    %q: %s\n", rep.Intent, in.Note)
	default:
		fmt.Fprintf(w, "    %q %s\n", rep.Intent, in.Note)
	}
	fmt.Fprintf(w, "    Antigravity transcript intent: %s (%s); eval never reads the transcript\n", onOff(cfg.IsAntigravityTranscriptIntentEnabled()), cfg.Sources["antigravity_transcript_intent"])
	hdr("Anti-tampering")
	switch {
	case t.Tampering != nil:
		fmt.Fprintf(w, "    verdict: %s - %s\n", t.Tampering.Decision, t.Tampering.Reason)
	case t.TamperingLimit != nil:
		fmt.Fprintf(w, "    floor: %s - %s (later stages still run; the final verdict is at least %s)\n", t.TamperingLimit.Decision, t.TamperingLimit.Reason, t.TamperingLimit.Decision)
	case in.Aborted:
		fmt.Fprintln(w, "    no jev-guard files touched")
	default:
		fmt.Fprintln(w, "    no jev-guard files touched")
	}
	hdr("Boundary")
	switch {
	case t.Tampering != nil:
		fmt.Fprintln(w, "    skipped (anti-tampering decided)")
	case rep.BoundaryStatus == boundaryStatusSkipped:
		fmt.Fprintln(w, "    skipped (session aborted)")
	case rep.BoundaryStatus == boundaryStatusNoRoot:
		fmt.Fprintln(w, "    no workspace root reported by the harness")
	case rep.BoundaryStatus == boundaryStatusNoTarget && call.NoWorkspaceRoot:
		fmt.Fprintln(w, "    no local target or command requires a workspace root")
	case rep.BoundaryStatus == boundaryStatusNoTarget:
		fmt.Fprintln(w, "    no target path: treated as contained")
	case rep.BoundaryStatus == boundaryStatusContained && len(call.AdditionalTargets) > 0:
		fmt.Fprintln(w, "    all targets are inside the workspace")
	case rep.BoundaryStatus == boundaryStatusContained:
		fmt.Fprintln(w, "    target is inside the workspace")
	case call.PatchTargetsUnverified:
		fmt.Fprintln(w, "    patch targets could not be verified at the working directory")
	case len(call.Targets()) == 0:
		fmt.Fprintln(w, "    working directory is OUTSIDE the workspace (or could not be resolved)")
	case len(call.AdditionalTargets) > 0:
		fmt.Fprintln(w, "    a target or the working directory is OUTSIDE the workspace (or could not be resolved)")
	default:
		fmt.Fprintln(w, "    target is OUTSIDE the workspace (or could not be resolved)")
	}
	hdr("Fastpath")
	switch {
	case t.Tampering != nil:
		fmt.Fprintln(w, "    skipped (anti-tampering decided)")
	case in.Aborted:
		fmt.Fprintln(w, "    skipped (session aborted)")
	case !t.FastpathRan:
		fmt.Fprintln(w, "    disabled")
	case t.Fastpath != nil:
		fmt.Fprintf(w, "    verdict: %s - %s\n", t.Fastpath.Decision, t.Fastpath.Reason)
	default:
		fmt.Fprintln(w, "    no verdict (falls through to TypeSafe)")
	}
	hdr("TypeSafe")
	switch {
	case t.Tampering != nil:
		fmt.Fprintln(w, "    not consulted (anti-tampering decided)")
	case in.Aborted:
		fmt.Fprintln(w, "    skipped (session aborted)")
	case t.SemanticRan && t.EvalErr != nil:
		fmt.Fprintf(w, "    error: %v\n", t.EvalErr)
	case t.SemanticRan && t.Judgments != nil:
		model := rep.TypeSafeModel
		if model == "" {
			model = "not reported"
		}
		if t.CacheHit {
			fmt.Fprintf(w, "    source:    judgment cache hit\n")
		}
		fmt.Fprintf(w, "    model:     %s\n", model)
		b, _ := json.MarshalIndent(t.Judgments, "    ", "  ")
		fmt.Fprintf(w, "    judgments: %s\n", b)
	case t.WouldSendToJudge:
		fmt.Fprintln(w, "    would be sent to TypeSafe (skipped, --offline)")
	case !t.FastpathRan:
		fmt.Fprintln(w, "    not consulted (transcript guard decided)")
	default:
		fmt.Fprintln(w, "    not consulted (fastpath decided)")
	}
	hdr("Decision")
	if rep.Decision == "" {
		fmt.Fprintln(w, "    none (undetermined offline)")
	} else {
		fmt.Fprintf(w, "    %s: %s (source: %s)\n", strings.ToUpper(rep.Decision), rep.Reason, rep.Source)
	}
	hdr("Harness output")
	if rep.HookExitCode == nil {
		fmt.Fprintln(w, "    n/a")
		hdr("Hook exit code")
		fmt.Fprintln(w, "    n/a")
		return
	}
	fmt.Fprintf(w, "    %s\n", rep.HarnessOutput)
	hdr("Hook exit code")
	fmt.Fprintf(w, "    %d\n", *rep.HookExitCode)
}
