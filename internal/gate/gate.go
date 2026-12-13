package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"jev-guard/pkg/auditlog"
	"jev-guard/pkg/boundary"
	"jev-guard/pkg/config"
	"jev-guard/pkg/evaluator"
	"jev-guard/pkg/fastpath"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/judgmentcache"
	"jev-guard/pkg/policy"
	"jev-guard/pkg/session"
	"jev-guard/pkg/transcript"
)

const (
	gateDeadline = 10 * time.Second
	maxHookInput = 8 << 20
)

// defaultConfigLoader returns fn when set, or config.LoadConfigForCall.
func defaultConfigLoader(fn func(*harness.NormalizedToolCall) *config.Config) func(*harness.NormalizedToolCall) *config.Config {
	if fn != nil {
		return fn
	}
	return config.LoadConfigForCall
}

// gateRunOptions carries per-invocation dependencies for runGate.
// Production ExecuteGate passes the zero value, which loads configuration from
// the real OS account profile and uses the process working directory.
type gateRunOptions struct {
	initialize func() error
	loadConfig func(*harness.NormalizedToolCall) *config.Config
	workDir    string
}

// hookReply is delivered only by the gate supervisor. The worker may
// still be unwinding when the supervisor returns a deadline hold.
type hookReply struct {
	exitCode   int
	output     []byte
	diagnostic string
}

type hookStreams struct {
	input          io.Reader
	output, stderr io.Writer
}

// ExecuteGate runs the hook gate against standard I/O for the expected harness.
func ExecuteGate(expectedHarness harness.HarnessType) int {
	ctx, cancel := context.WithTimeout(context.Background(), gateDeadline)
	defer cancel()
	return runGate(ctx, expectedHarness, gateRunOptions{}, hookStreams{os.Stdin, os.Stdout, os.Stderr})
}

// Reply protocols of post-tool events. A post event that cannot finish still
// replies in its harness's post protocol: nothing for Claude Code (the reason
// goes to stderr) and the empty object for Antigravity.
const (
	postToolUseProtocol            harness.HarnessType = "post_tool_use"
	antigravityPostToolUseProtocol harness.HarnessType = "antigravity_post_tool_use"
)

type enforcementState struct {
	checking atomic.Bool
	denial   atomic.Pointer[hookReply]
}

func runGate(ctx context.Context, expectedHarness harness.HarnessType, opts gateRunOptions, streams hookStreams) (code int) {
	var state enforcementState
	var protocol atomic.Value
	protocol.Store(expectedHarness)
	failure := func(reason string) hookReply {
		if reply := state.denial.Load(); reply != nil {
			return *reply
		}
		current := protocol.Load().(harness.HarnessType)
		if current == harness.HarnessAntigravity && ctx.Err() != nil && state.checking.Load() {
			return formatHookReply(&harness.NormalizedToolCall{Harness: current}, harness.EvaluationResult{
				Decision: harness.DecisionDeny, Reason: reason, Source: "fatal_error",
			})
		}
		switch current {
		case postToolUseProtocol:
			return hookReply{diagnostic: reason}
		case antigravityPostToolUseProtocol:
			return hookReply{output: []byte("{}\n"), diagnostic: reason}
		}
		return formatHookReply(&harness.NormalizedToolCall{Harness: current}, harness.EvaluationResult{
			Decision: harness.DecisionAsk,
			Reason:   reason,
			Source:   "fatal_error",
		})
	}

	defer func() {
		if recover() != nil {
			code = deliverHookReply(streams, failure(hookInternalError))
		}
	}()
	reply := awaitHookReply(ctx, failure, func() hookReply {
		return evaluateHookInput(ctx, streams, opts, &protocol, failure, &state)
	})
	return deliverHookReply(streams, reply)
}

func evaluateHookInput(ctx context.Context, streams hookStreams, opts gateRunOptions, protocol *atomic.Value, failure func(string) hookReply, state *enforcementState) hookReply {
	expected := protocol.Load().(harness.HarnessType)
	input, err := readStandardInput(streams.input)
	var call *harness.NormalizedToolCall
	var post bool
	var readFailure string
	oversized := errors.Is(err, errHookInputTooLarge)
	switch {
	case oversized:
		call, post = harness.ParseTruncatedGatePayload(input, expected)
		if call == nil {
			return failure("Failed to read standard input: " + err.Error())
		}
		if !post {
			readFailure = "Failed to read standard input: " + err.Error()
		}
	case err != nil:
		return failure("Failed to read standard input: " + err.Error())
	default:
		call, post, err = harness.ParseGatePayload(input, expected)
		if err != nil {
			return failure("Failed to parse tool call payload: " + err.Error())
		}
	}
	// The audit log's duration_ms starts once the payload is read and parsed, so it
	// covers config loading and evaluation but not process start-up or reading stdin.
	start := time.Now()
	if expected != harness.HarnessUnknown && call.Harness != expected {
		return failure("Unexpected hook payload format")
	}
	if opts.workDir != "" && call.BoundaryCwd == "" && call.AgentCwd {
		call.BoundaryCwd = opts.workDir
	}
	switch {
	case post && call.Harness == harness.HarnessAntigravity:
		protocol.Store(antigravityPostToolUseProtocol)
	case post:
		protocol.Store(postToolUseProtocol)
	case readFailure == "":
		protocol.Store(call.Harness)
	}

	if post || readFailure != "" {
		reply := evaluateTaintHook(call, post, oversized, opts, streams.stderr)
		if readFailure != "" {
			return failure(readFailure)
		}
		return reply
	}

	lookups := new(boundary.PathLookups)
	var cfg *config.Config
	if opts.initialize == nil && opts.loadConfig == nil {
		state.checking.Store(true)
		cfg, err = config.LoadHookConfig(call, lookups, false)
	} else {
		if opts.initialize != nil {
			err = opts.initialize()
		}
		if err == nil {
			state.checking.Store(true)
			cfg = defaultConfigLoader(opts.loadConfig)(call)
		}
	}
	if err != nil {
		return failure("Cannot initialize user config: " + err.Error())
	}
	writeHookDiagnostics(streams.stderr, cfg.Diagnostics)
	return evaluateHook(ctx, call, cfg, lookups, streams.stderr, start, state)
}

func evaluateTaintHook(call *harness.NormalizedToolCall, post, oversized bool, opts gateRunOptions, stderr io.Writer) hookReply {
	var cfg *config.Config
	var err error
	if opts.initialize == nil && opts.loadConfig == nil {
		cfg, err = config.LoadHookConfig(call, nil, true)
	} else {
		// In-process tests supply settings independently of startup.
		cfg = defaultConfigLoader(opts.loadConfig)(call)
	}

	// Publish taint before sending optional diagnostics or preparing a hold.
	var reply hookReply
	if post {
		var output bytes.Buffer
		code := runPostToolUse(call, cfg, &output, stderr)
		reply = hookReply{exitCode: code, output: output.Bytes()}
	} else {
		markToolTaint(call, cfg, stderr)
	}
	if opts.initialize != nil {
		err = opts.initialize()
	}
	if err != nil {
		fmt.Fprintf(stderr, "jev-guard: cannot load user taint settings: %v\n", err)
	}
	if oversized && post {
		fmt.Fprintf(stderr, "jev-guard: %v; read the post-tool event from its start\n", errHookInputTooLarge)
	}
	writeHookDiagnostics(stderr, cfg.Diagnostics)
	return reply
}

func writeHookDiagnostics(stderr io.Writer, diagnostics []string) {
	for _, diagnostic := range diagnostics {
		fmt.Fprintf(stderr, "jev-guard: %s\n", diagnostic)
	}
}

func deliverHookReply(streams hookStreams, reply hookReply) int {
	if reply.exitCode == 2 {
		fmt.Fprintln(streams.stderr, string(reply.output))
	} else if len(reply.output) > 0 {
		if _, err := streams.output.Write(reply.output); err != nil {
			fmt.Fprintf(streams.stderr, "jev-guard: cannot write hook response: %v\n", err)
			return 2
		}
	}
	if reply.diagnostic != "" {
		fmt.Fprintln(streams.stderr, "jev-guard:", reply.diagnostic)
	}
	return reply.exitCode
}

const hookInternalError = "jev-guard hook encountered an internal error"

func awaitHookReply(ctx context.Context, failure func(string) hookReply, work func() hookReply) hookReply {
	done := make(chan hookReply, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- failure(hookInternalError)
			}
		}()
		done <- work()
	}()
	select {
	case reply := <-done:
		if ctx.Err() == nil {
			return reply
		}
	case <-ctx.Done():
	}
	return failure("jev-guard hook exceeded its evaluation deadline")
}

// evaluateHook decides call and writes its audit entry. start is when the hook
// payload was parsed; the entry's duration runs from there to the verdict.
func evaluateHook(ctx context.Context, call *harness.NormalizedToolCall, cfg *config.Config, lookups *boundary.PathLookups, stderr io.Writer, start time.Time, state *enforcementState) hookReply {
	if lookups == nil {
		lookups = new(boundary.PathLookups)
	}
	if lookups.Scope == nil {
		lookups.Scope = boundary.NewScope()
	}
	e := &fastpath.Evaluation{Paths: lookups}
	tampering := checkGateTampering(e, call, cfg)
	// Never downgrade an unfinished check or a pending hard denial to an
	// approvable timeout. Ordinary evaluation keeps its usual fallback.
	if ctx.Err() == nil && (cfg.Mode == "audit" || !fastpath.IsTamperingDenial(tampering)) {
		state.checking.Store(false)
	}
	var result *harness.EvaluationResult
	var model string
	if hold := sessionHold(call, cfg, stderr, tampering); hold != nil {
		result = applyAuditMode(hold, cfg.Mode)
	} else {
		trace := traceAfterTampering(ctx, call, cfg, false, tampering, e)
		result, model = trace.Final, trace.JudgedModel()
		if trace.CacheWarning != "" {
			fmt.Fprintf(stderr, "jev-guard: warning: %s\n", trace.CacheWarning)
		}
		if result.TaintNote != "" {
			fmt.Fprintf(stderr, "jev-guard: taint %s\n", result.TaintNote)
		}
	}
	// The Windows clock can tick slower than a fast verdict, which then measures as zero.
	// A zero Duration means "not measured" to LogAuditWith, so keep a measured one above it.
	details := config.AuditDetails{Model: model, Duration: max(time.Since(start), time.Microsecond)}
	// A deadline during audit I/O must never turn a completed denial into a prompt.
	reply := formatHookReply(call, *result)
	if result.Decision == harness.DecisionDeny && ctx.Err() == nil {
		state.denial.Store(&reply)
	}
	var rotateErr *auditlog.RotateError
	if auditErr := cfg.LogAuditWithContext(ctx, call, result, details); errors.As(auditErr, &rotateErr) || errors.Is(auditErr, auditlog.ErrDeliveryUnknown) {
		fmt.Fprintf(stderr, "Warning: %v\n", auditErr)
	} else if auditErr != nil {
		fmt.Fprintf(stderr, "Warning: failed to write audit entry: %v\n", auditErr)
	}
	return reply
}

// Session hold sources reported when context awareness stops a tool call
// before evaluation.
const (
	sourceSessionAborted   = "session_aborted"
	sourceSessionReadError = "session_read_error"
)

// applySessionContext resolves the user's prompt intent for the call when context
// awareness is enabled. It returns a force_ask hold when the session recorded an
// abort (regardless of turn: a successful ingest of a new prompt already clears it,
// so a mismatch only means that ingest failed), when the session state cannot be read
// or decoded (an unreadable session might be an aborted one, so it fails closed), or
// when the latest Antigravity transcript request is a stop command. Otherwise it sets
// call.UserIntent from the turn-matched session prompt and the transcript, copies the
// session's taint (if any) into call.Taint, and returns nil. An absent or expired session is not an error. The hold is returned before
// audit-mode rewriting.
func applySessionContext(call *harness.NormalizedToolCall, cfg *config.Config, stderr io.Writer) *harness.EvaluationResult {
	if !cfg.IsContextAwarenessEnabled() {
		return nil
	}
	session.SetSessionTTL(cfg.IntentTTL())
	sessionID := call.SessionID
	if sessionID == "" {
		sessionID = "default"
	}
	sessState, err := session.LoadSession(sessionID)
	if err != nil {
		fmt.Fprintf(stderr, "jev-guard: cannot read session state for '%s' (%s): %v\n", sessionID, session.SessionFilePath(sessionID), err)
		return &harness.EvaluationResult{
			Decision:   harness.DecisionForceAsk,
			Reason:     fmt.Sprintf("Action held: session state could not be read, so a recorded abort/stop signal cannot be ruled out: %v", err),
			Source:     sourceSessionReadError,
			Confidence: 1.0,
		}
	}
	if sessState != nil {
		if sessState.Aborted {
			return abortedSessionResult()
		}
		if call.TurnUnusable || sessState.TurnUnusable {
			// Neither side can prove which turn the prompt belongs to.
		} else if intent := resolveUserIntent(call.TurnID, sessState.TurnID, call.TurnKey, sessState.TurnKey, sessState.Prompt); intent != "" {
			call.UserIntent = intent
		}
		if sessState.Tainted && cfg.EffectiveTaintMode() != config.TaintModeOff {
			taint := session.TaintSource{ToolName: "unknown tool"}
			if sessState.TaintSource != nil {
				taint = *sessState.TaintSource
			}
			call.Taint = &taint
		}
	}
	// An empty home fails transcript path validation, which leaves the call unchanged.
	home, _ := os.UserHomeDir()
	if applyTranscriptIntent(call, cfg, home, stderr) {
		return abortedSessionResult()
	}
	return nil
}

// Resolve the configured audit files once per call, with a separate lookup
// budget so that resolving policy cannot consume the tool target budget. Keep the names reserved between rotations.
func checkGateTampering(e *fastpath.Evaluation, call *harness.NormalizedToolCall, cfg *config.Config) *harness.EvaluationResult {
	if cfg != nil && cfg.AuditLogPath != "" {
		path := cfg.AuditLogPath
		live := auditlog.LivePath(path)
		auditPaths := &boundary.PathLookups{Scope: boundary.NewScope()}
		for _, file := range []string{live, auditlog.RotatedPath(path), auditlog.LockPath(path)} {
			e.ProtectedFiles = append(e.ProtectedFiles, file)
			canonical, err := auditPaths.CanonicalizePath(file)
			if errors.Is(err, boundary.ErrWorkBudgetExhausted) {
				// A deep configured path can exhaust even its own scope. Resolve
				// existing aliases directly, including parents of missing siblings.
				canonical, err = filepath.EvalSymlinks(file)
				if os.IsNotExist(err) {
					parent, base := filepath.Split(file)
					if resolved, parentErr := filepath.EvalSymlinks(parent); parentErr == nil {
						canonical, err = filepath.Join(resolved, base), nil
					}
				}
			}
			// A valid live path can exceed a component or whole-path limit once
			// suffixed. Doctor and rotation report this separately from tool access.
			if file != live && errors.Is(err, boundary.ErrPathTooLong) {
				continue
			}
			if errors.Is(err, boundary.ErrResolutionLimit) {
				return &harness.EvaluationResult{Decision: harness.DecisionDeny, Source: "fastpath_tampering", Reason: "Cannot verify the configured audit log path", Confidence: 1}
			}
			if err == nil && canonical != "" && canonical != file {
				e.ProtectedFiles = append(e.ProtectedFiles, canonical)
			}
		}
	}
	return e.CheckAntiTampering(call)
}

// gateHold returns a verdict that stops the call before the gate runs. Anti-tampering
// comes first: its DENY is stronger than any session hold and must not be downgraded
// to a hold the user could approve. Its ASK for limits, read-only self-invocation, or hook-config changes is not a
// hold: traceGateEvaluation applies it as a floor.
func gateHold(call *harness.NormalizedToolCall, cfg *config.Config, stderr io.Writer) *harness.EvaluationResult {
	e := &fastpath.Evaluation{Paths: &boundary.PathLookups{Scope: boundary.NewScope()}}
	return sessionHold(call, cfg, stderr, checkGateTampering(e, call, cfg))
}

func sessionHold(call *harness.NormalizedToolCall, cfg *config.Config, stderr io.Writer, tampering *harness.EvaluationResult) *harness.EvaluationResult {
	if fastpath.IsTamperingDenial(tampering) {
		return tampering
	}
	return applySessionContext(call, cfg, stderr)
}

// abortedSessionResult is the verdict the hook returns while an abort/stop signal is active.
func abortedSessionResult() *harness.EvaluationResult {
	return &harness.EvaluationResult{
		Decision:   harness.DecisionForceAsk,
		Reason:     "Action held: an active abort/stop signal was recorded for this session",
		Source:     sourceSessionAborted,
		Confidence: 1.0,
	}
}

// applyTranscriptIntent reads the latest user request from the Antigravity transcript when
// the harness and the antigravity_transcript_intent setting allow it.
// It sets call.UserIntent and returns false normally, or returns true when that request
// is a stop/abort command. An unusable latest user message or a redirected transcript location
// clears any session-cache intent already on the call, because the newest user message is
// authoritative and older intent must never be used as a fallback. Other errors (e.g.
// transcript unavailable) leave the call unchanged.
func applyTranscriptIntent(call *harness.NormalizedToolCall, cfg *config.Config, home string, stderr io.Writer) bool {
	if call.Harness != harness.HarnessAntigravity || !cfg.IsAntigravityTranscriptIntentEnabled() {
		return false
	}
	text, err := transcript.LatestUserInput(call.TranscriptPath, call.SessionID, home)
	if err != nil {
		if errors.Is(err, transcript.ErrUnusableUserInput) || errors.Is(err, transcript.ErrUntrustedLocation) {
			// The newest user message is authoritative; never fall back to older intent.
			call.UserIntent = ""
		}
		if !errors.Is(err, transcript.ErrNoUserInput) {
			fmt.Fprintf(stderr, "jev-guard: antigravity transcript intent unavailable: %v\n", err)
		}
		return false
	}
	if session.IsNegativeIntent(text) {
		// A hold carries no intent, even one a turn-matched session prompt supplied.
		call.UserIntent = ""
		return true
	}
	call.UserIntent = text
	return false
}

var errHookInputTooLarge = fmt.Errorf("hook payload exceeds %d bytes", maxHookInput)

// readStandardInput reads the hook payload. A payload over maxHookInput
// returns its first maxHookInput bytes with errHookInputTooLarge.
func readStandardInput(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxHookInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHookInput {
		return data[:maxHookInput], errHookInputTooLarge
	}
	return data, nil
}

// gateTrace records the intermediate results of the gate pipeline so that both the
// hook path and `jev-guard eval --explain` share a single implementation.
type gateTrace struct {
	Tampering      *harness.EvaluationResult // an anti-tampering DENY that decided the call
	TamperingLimit *harness.EvaluationResult // anti-tampering's ASK floor for limits, read-only self-invocation, or hook-config changes
	FastpathRan    bool
	Fastpath       *harness.EvaluationResult
	BoundaryRan    bool
	Contained      bool
	SemanticRan    bool
	CacheHit       bool
	// CacheWarning is a non-fatal judgment cache problem for the caller's stderr.
	CacheWarning     string
	Judgments        *evaluator.JevJudgments
	EvalErr          error
	WouldSendToJudge bool
	// MCPRule is the user MCP policy rule for an MCP call (zero for built-in tools), and
	// MCPPolicyNote records an allow rule that matched a call not eligible to skip the judge.
	MCPRule       config.MCPRule
	MCPPolicyNote string
	Final         *harness.EvaluationResult
}

// JudgedModel returns the semantic model that answered, or "" when no
// semantic response was received.
func (t *gateTrace) JudgedModel() string {
	if t == nil || t.Judgments == nil {
		return ""
	}
	return t.Judgments.Model
}

type boundaryResult struct {
	contained bool
	err       error
}

// cachedBoundaryChecker shares path resolution between the trace and fastpath
// for one evaluation. Distinct targets (including URI forms) stay independent.
type cachedBoundaryChecker struct {
	checker fastpath.BoundaryChecker
	results map[[2]string]boundaryResult
}

func (c *cachedBoundaryChecker) IsPathContained(target, cwd string) (bool, error) {
	key := [2]string{target, cwd}
	if result, ok := c.results[key]; ok {
		return result.contained, result.err
	}
	contained, err := c.checker.IsPathContained(target, cwd)
	if c.results == nil {
		c.results = make(map[[2]string]boundaryResult)
	}
	c.results[key] = boundaryResult{contained: contained, err: err}
	return contained, err
}

// traceGateEvaluation runs anti-tampering, boundary, fastpath, semantic evaluation, and policy.
// When offline is true the TypeSafe call is skipped and Final is nil if fastpath had no verdict
// (unless anti-tampering supplies a verdict or sets an ASK floor).
func traceGateEvaluation(call *harness.NormalizedToolCall, cfg *config.Config, offline bool) *gateTrace {
	return traceGateEvaluationWithContext(context.Background(), call, cfg, offline)
}

func traceGateEvaluationWithContext(ctx context.Context, call *harness.NormalizedToolCall, cfg *config.Config, offline bool) *gateTrace {
	e := &fastpath.Evaluation{Paths: &boundary.PathLookups{Scope: boundary.NewScope()}}
	return traceAfterTampering(ctx, call, cfg, offline, checkGateTampering(e, call, cfg), e)
}

func traceAfterTampering(ctx context.Context, call *harness.NormalizedToolCall, cfg *config.Config, offline bool, tampering *harness.EvaluationResult, e *fastpath.Evaluation) *gateTrace {
	if fastpath.IsTamperingDenial(tampering) {
		return &gateTrace{Tampering: tampering, Final: applyAuditMode(tampering, cfg.Mode)}
	}
	if tampering == nil {
		return traceGateStages(ctx, call, cfg, offline, cfg.Mode, e)
	}
	// Non-denial anti-tampering results are floors, including limits and hook-config changes:
	// the later stages still run, so a DENY from them stands, and nothing weaker than ASK does.
	trace := traceGateStages(ctx, call, cfg, offline, "", e)
	trace.TamperingLimit = tampering
	if trace.Final == nil || (decisionRank(trace.Final.Decision) < decisionRank(tampering.Decision) || trace.Final.Decision == tampering.Decision && tampering.Source == fastpath.SourceHookConfig) {
		floor := *tampering
		if trace.Final != nil {
			floor.TaintNote = trace.Final.TaintNote
		}
		trace.Final = &floor
	}
	trace.Final = applyAuditMode(trace.Final, cfg.Mode)
	return trace
}

// decisionRank orders decisions from least to most restrictive.
func decisionRank(d harness.Decision) int {
	switch d {
	case harness.DecisionAsk:
		return 1
	case harness.DecisionForceAsk:
		return 2
	case harness.DecisionDeny:
		return 3
	}
	return 0
}

// traceGateStages runs the stages after anti-tampering. mode is the audit mode applied to
// the final verdict.
func traceGateStages(ctx context.Context, call *harness.NormalizedToolCall, cfg *config.Config, offline bool, mode string, e *fastpath.Evaluation) *gateTrace {
	trace := &gateTrace{}
	resolver := e.NewCallResolver(call)
	var checker fastpath.BoundaryChecker
	if resolver != nil {
		checker = &cachedBoundaryChecker{checker: resolver}
	}
	trace.BoundaryRan = true
	trace.Contained = checkWorkspaceBoundary(call, checker)

	var fastFilter *fastpath.Filter
	// The user MCP policy applies after the floors: anti-tampering (already run), then the
	// sensitive-file, boundary and argument floors of the fast-path filter, which never
	// allows an MCP call; taint escalation applies to every verdict below.
	mcpRule := cfg.MCPRule(call.MCP)
	trace.MCPRule = mcpRule
	// The MCP floors also run with fastpath disabled. A nil filter result
	// continues evaluation.
	if cfg.IsFastpathEnabled() || call.MCP != nil {
		trace.FastpathRan = true
		fastFilter = fastpath.NewFilter(checker, cfg)
		if fastResult := fastFilter.EvaluateWith(call, e); fastResult != nil {
			trace.Fastpath = fastResult
			verdict := fastResult
			if call.MCP != nil {
				verdict = mcpDenyOverFloor(mcpRule, fastResult)
			}
			trace.Final = applyAuditMode(applyTaintWithLookups(call, verdict, cfg, sharedSensitiveChecker(cfg, fastFilter, e), e.Paths), mode)
			return trace
		}
	} else {
		// With the opt-in on, the transcript is an authorization input whether or not the fast path runs.
		if cfg.IsAntigravityTranscriptIntentEnabled() {
			if result := e.CheckTranscriptTampering(call); result != nil {
				trace.Final = applyAuditMode(result, mode)
				return trace
			}
		}
		if hold := fastpath.CheckUnverifiedArguments(call); hold != nil {
			trace.Final = applyAuditMode(applyTaintWithLookups(call, hold, cfg, sharedSensitiveChecker(cfg, fastFilter, e), e.Paths), mode)
			return trace
		}
	}

	if call.MCP != nil {
		verdict, note := mcpPolicyVerdict(call, mcpRule, fastFilter)
		if verdict != nil {
			trace.Final = applyAuditMode(applyTaintWithLookups(call, verdict, cfg, sharedSensitiveChecker(cfg, fastFilter, e), e.Paths), mode)
			return trace
		}
		trace.MCPPolicyNote = note
	}

	if offline {
		trace.WouldSendToJudge = true
		return trace
	}

	evidence := policy.BoundaryEvidence{
		Contained:    trace.Contained,
		PathVerified: isLocalPathVerifiedWithLookups(call, trace.Contained, e.Paths),
		Egress:       policy.IsEgressCall(call),
	}
	trace.SemanticRan = true
	trace.Judgments, trace.CacheHit, trace.CacheWarning, trace.EvalErr = evaluateSemanticWithCache(ctx, call, cfg, evidence.PathVerified)

	pol := policy.NewDefaultPolicy()
	resolved := pol.ResolveWithEvidence(trace.Judgments, evidence, trace.EvalErr)
	trace.Final = withMCPPolicyNote(applyAuditMode(applyTaintWithLookups(call, resolved, cfg, sharedSensitiveChecker(cfg, fastFilter, e), e.Paths), mode), trace.MCPPolicyNote)
	return trace
}

func checkWorkspaceBoundary(call *harness.NormalizedToolCall, checker fastpath.BoundaryChecker) bool {
	if call.ConflictingCommands || call.PatchTargetsUnverified || call.MCP != nil && call.MCP.ArgumentsUnverified {
		return false
	}
	if contained, err := fastpath.WorkingDirectoryContained(call, checker); err != nil || !contained {
		return false
	}
	for _, target := range call.Targets() {
		if !targetContained(call, target, checker) {
			return false
		}
	}
	return true
}

// targetContained reports whether one of the call's targets lies inside the workspace.
func targetContained(call *harness.NormalizedToolCall, target string, checker fastpath.BoundaryChecker) bool {
	// A fetch tool's target is a network URL, not a local path, so there is nothing to
	// contain. Resolving it as a path fails on Windows (`?` is not a valid name character)
	// and would turn every WebFetch into a boundary escape. Only outbound tools get this:
	// any other tool's "x://../.." target is still resolved, because the OS reads it as a
	// relative path.
	if fastpath.IsNetworkTarget(call.ToolName, target) {
		return true
	}
	if checker == nil {
		return false
	}
	// Check every path the tool may open, as the fast path does: a file URI is decoded, and a
	// target that cannot be tied to one local path is never contained.
	paths, ok := fastpath.TargetPaths(call, target)
	if !ok {
		return false
	}
	for _, path := range paths {
		for _, dir := range fastpath.TargetDirs(call) {
			contained, err := checker.IsPathContained(path, dir)
			if err != nil || !contained {
				return false
			}
		}
	}
	return true
}

// singleTargetFileTools maps each allowlisted file tool to its canonical path
// argument. A call is only verified when TargetPath came from that argument
// and no other path-like argument is present, so a payload cannot smuggle a
// higher-priority in-workspace key past the resolver while the tool acts on
// its real (out-of-workspace) argument.
var singleTargetFileTools = map[string]string{
	"Read": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "Write": "file_path",
	"NotebookEdit":  "notebook_path",
	"write_to_file": "TargetFile", "replace_file_content": "TargetFile", "view_file": "AbsolutePath",
	"write_file": "Path", "edit_file": "Path",
}

// isExecutionSensitivePath reports whether target lies in a directory or file
// that runs code or configures the agent. Matching is case-insensitive and
// accepts both slash styles.
func isExecutionSensitivePath(target string) bool {
	segments := strings.Split(boundary.TrimComponentSuffixes(strings.ReplaceAll(target, "\\", "/")), "/")
	for i, seg := range segments {
		seg = strings.ToLower(strings.TrimSpace(seg))
		if fastpath.ExecutionSensitiveDirs[seg] {
			return true
		}
		if i == len(segments)-1 && fastpath.ExecutionSensitiveFiles[seg] {
			return true
		}
	}
	return false
}

// isLocalPathVerified reports whether the local resolver positively proved a
// filesystem target is inside the workspace. Shell commands, empty targets
// (where checkWorkspaceBoundary is vacuously true), URLs, mixed path
// arguments and execution-sensitive paths never qualify.
func isLocalPathVerified(call *harness.NormalizedToolCall, contained bool) bool {
	return isLocalPathVerifiedWithLookups(call, contained, nil)
}

func isLocalPathVerifiedWithLookups(call *harness.NormalizedToolCall, contained bool, lookups *boundary.PathLookups) bool {
	key, ok := singleTargetFileTools[call.ToolName]
	target := strings.TrimSpace(call.TargetPath)
	if !contained || !ok || target == "" || strings.TrimSpace(call.Command) != "" || strings.Contains(target, "://") {
		return false
	}
	scope := newPathScope(call, lookups)
	return harness.HasSingleTargetArg(call, key) && !scope.isExecutionSensitive(target) && pathProofResolvable(target, scope.cwd)
}

// pathProofResolvable withholds proof when an existing path component cannot
// be resolved. CanonicalizePath falls back to lexical paths for dangling links;
// a Write could follow such a link into configuration when creating its target.
// Missing ordinary files remain eligible if their nearest existing parent resolves.
func pathProofResolvable(target, cwd string) bool {
	if !filepath.IsAbs(target) {
		target = filepath.Join(cwd, target)
	}
	for {
		if _, err := os.Lstat(target); err == nil {
			_, err = filepath.EvalSymlinks(target)
			return err == nil
		} else if !os.IsNotExist(err) {
			return false
		}
		parent := filepath.Dir(target)
		if parent == target {
			return false
		}
		target = parent
	}
}

// evaluateSemanticWithCache asks TypeSafe for judgments, reading and writing the
// judgment cache when it is enabled. It reports whether the judgments came from
// the cache and a non-fatal cache warning for the caller to print.
func evaluateSemanticWithCache(ctx context.Context, call *harness.NormalizedToolCall, cfg *config.Config, pathVerified bool) (judgments *evaluator.JevJudgments, cacheHit bool, cacheWarning string, err error) {
	client := evaluator.NewClient(cfg.APIKey, cfg.BaseURL, cfg.Model, cfg.Timeout)
	var cacheKey string
	if cfg.IsJudgmentCacheEnabled() && client.APIKey != "" && config.ValidateBaseURL(client.BaseURL) == nil {
		if key, err := client.CacheKey(call, pathVerified); err == nil {
			cacheKey = key
			if cached, hit := judgmentcache.Lookup(cacheKey, call.UserIntent != "", pathVerified, cfg.JudgmentCacheTTL()); hit {
				return cached, true, "", nil
			}
		}
	}

	evalCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	requestedAt := time.Now()
	var cacheGen uint64
	var cacheGenOK bool
	if cacheKey != "" {
		cacheGen, cacheGenOK = judgmentcache.CurrentGeneration()
	}
	judgments, err = client.EvaluateWithPathVerification(evalCtx, call, pathVerified)
	if errors.Is(err, evaluator.ErrAuthFailure) {
		// A rejected key must stop serving judgments cached under it, and
		// requests already in flight must not repopulate the cache. This runs
		// even when caching is disabled, because entries from an earlier
		// enabled period would otherwise be served again on re-enable. The
		// verdict is unchanged: the error still resolves to fail-safe ASK.
		// ErrCacheUnavailable means no account home, so there is no cache.
		if invErr := judgmentcache.Invalidate(); invErr != nil && !errors.Is(invErr, judgmentcache.ErrCacheUnavailable) {
			cacheWarning = fmt.Sprintf("could not clear judgment cache after authentication failure: %v", invErr)
		}
	}
	if err != nil || judgments == nil {
		return judgments, false, cacheWarning, err
	}
	if cacheKey != "" && cacheGenOK {
		_ = judgmentcache.Store(cacheKey, judgments, cfg.JudgmentCacheTTL(), requestedAt, cacheGen)
		judgmentcache.MaybeSweep(cfg.JudgmentCacheMaxEntriesLimit(), cfg.JudgmentCacheMaxBytesLimit())
	}
	return judgments, false, "", nil
}

// applyAuditMode converts a blocking verdict to allow in audit mode. The converted
// result keeps the verdict it replaced in OriginalDecision for the audit log.
func applyAuditMode(result *harness.EvaluationResult, mode string) *harness.EvaluationResult {
	if mode != "audit" {
		return result
	}

	if result.Decision == harness.DecisionDeny || result.Decision == harness.DecisionAsk || result.Decision == harness.DecisionForceAsk {
		return &harness.EvaluationResult{
			Decision:         harness.DecisionAllow,
			Reason:           fmt.Sprintf("[AUDIT-MODE: %s] %s", result.Decision, result.Reason),
			Source:           result.Source,
			Confidence:       result.Confidence,
			TaintNote:        result.TaintNote,
			OriginalDecision: result.Decision,
		}
	}

	return result
}

func formatHookReply(call *harness.NormalizedToolCall, result harness.EvaluationResult) hookReply {
	exitCode, output, err := harness.FormatResponseForCall(call, result)
	if exitCode == 0 && len(output) > 0 {
		output = append(output, '\n')
	}
	reply := hookReply{exitCode: exitCode, output: output}
	if err != nil {
		reply.diagnostic = err.Error()
	}
	return reply
}

func resolveUserIntent(callTurnID, sessionTurnID int, callTurnKey, sessionTurnKey, sessionPrompt string) string {
	if callTurnKey != "" || sessionTurnKey != "" {
		// A string key on either side requires the same key on both. Keyed sessions
		// normally store numeric turn 0, which the numeric rule below would accept for any call.
		if sessionTurnKey != callTurnKey {
			return ""
		}
		return sessionPrompt
	}
	if callTurnID == 0 || sessionTurnID == 0 || callTurnID == sessionTurnID {
		return sessionPrompt
	}
	return ""
}
