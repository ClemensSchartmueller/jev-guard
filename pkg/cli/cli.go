package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"jev-guard/pkg/config"
	"jev-guard/pkg/harness"
	"jev-guard/pkg/judgmentcache"
	"jev-guard/pkg/session"
)

// Version information configured at compile-time or defaulted.
var (
	Version = "0.8.0"
	Commit  = "none"
	Date    = "unknown"
)

// Action indicates whether the CLI handled the invocation or if gate evaluation should proceed.
type Action int

const (
	// ActionExecuteGate indicates standard tool-call evaluation should run against stdin.
	ActionExecuteGate Action = iota
	// ActionHandled indicates the CLI handled the request (e.g. --help, --version) and should terminate.
	ActionHandled
)

// Runner orchestrates command-line flag evaluation and terminal stream inspection.
type Runner struct {
	Stdout     io.Writer
	Stderr     io.Writer
	Stdin      io.Reader
	IsTerminal func() bool
	// EnsureUserConfig initializes CLI invocations when provided by the executable.
	EnsureUserConfig func() error
	// Eval implements the eval subcommand; it is provided by internal/gate (wired in main) because it reuses the gate pipeline.
	Eval func(args []string, stdin io.Reader, stdout, stderr io.Writer) int
	// Explain implements the explain subcommand (shorthand for eval --explain).
	Explain func(args []string, stdin io.Reader, stdout, stderr io.Writer) int
	// HTTPClient is used by doctor's network check; nil uses a default client.
	HTTPClient *http.Client
}

// Profile seams. Production code resolves these from the operating system
// user profile; tests replace them so they never touch the real ~/.jevguard
// or home directory.
var (
	// loadConfig resolves the effective config for a working directory.
	loadConfig = config.LoadConfig
	// trustRegistryPath is the user-owned project trust registry path.
	trustRegistryPath = config.TrustRegistryPath
	// inspectProjectConfig hashes a project config and checks it against the trust registry.
	inspectProjectConfig = config.InspectProjectConfig
	// proposeTrustRecord computes the record config trust prints; no other command needs it.
	proposeTrustRecord = config.ProposeTrustRecord
	// userHomeDir locates agent hook settings for init and doctor.
	userHomeDir = os.UserHomeDir
)

// NewRunner creates a Runner with injected I/O streams and terminal detector.
func NewRunner(stdout, stderr io.Writer, isTerminal func() bool) *Runner {
	return &Runner{
		Stdout:     stdout,
		Stderr:     stderr,
		Stdin:      os.Stdin,
		IsTerminal: isTerminal,
	}
}

// DefaultIsTerminal checks whether os.Stdin is an interactive character device.
func DefaultIsTerminal() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// EvaluateArgs examines command line arguments and terminal state to determine CLI workflow.
// EnsureUserConfig must be set in production (main.go does); a nil value skips
// the startup check entirely. Doctor skips it too: doctor is read-only, so it
// reports a missing or unusable user config instead of creating one.
func (r *Runner) EvaluateArgs(args []string) (Action, int) {
	isTerminal := len(args) == 0 && r.IsTerminal != nil && r.IsTerminal()
	readOnly := len(args) > 0 && strings.EqualFold(args[0], "doctor")
	if r.EnsureUserConfig != nil && !readOnly && (len(args) > 0 || isTerminal) {
		if err := r.EnsureUserConfig(); err != nil {
			if len(args) == 0 {
				fmt.Fprintf(r.Stderr, "jev-guard: cannot initialize user config: %v\n", err)
			} else {
				return r.handleStartupError(args, err)
			}
		}
	}
	if len(args) > 0 {
		return r.handleArgs(args)
	}

	if isTerminal {
		return r.handleTerminal()
	}

	return ActionExecuteGate, 0
}

func (r *Runner) handleStartupError(args []string, err error) (Action, int) {
	code := 2
	switch strings.ToLower(args[0]) {
	case "ingest", "end-turn", "end_turn":
		// Claude Code treats exit 2 from these hooks as a blocking error, and
		// the gate's own config check already holds tool calls on any startup
		// error, so these hooks never block on one.
		code = 1
	}
	if errors.Is(err, config.ErrAccountHomeUnavailable) {
		switch strings.ToLower(args[0]) {
		case "status", "-v", "--version", "-version", "version", "-h", "--help", "-help", "help":
			return r.handleArgs(args)
		case "cache":
			if len(args) == 1 || strings.EqualFold(args[1], "status") || strings.EqualFold(args[1], "stats") {
				return r.handleArgs(args)
			}
		}
	}
	fmt.Fprintf(r.Stderr, "jev-guard: cannot initialize user config: %v\n", err)
	return ActionHandled, code
}

func (r *Runner) handleArgs(args []string) (Action, int) {
	switch strings.ToLower(args[0]) {
	case "-v", "--version", "-version", "version":
		return r.printVersion()
	case "-h", "--help", "-help", "help":
		return r.printHelp()
	case "ingest":
		return r.handleIngest(args[1:])
	case "end-turn", "end_turn":
		return r.handleEndTurn(args[1:])
	case "clear-intent", "clear_intent":
		return r.handleClearIntent(args[1:])
	case "cache":
		if len(args) == 1 {
			return r.handleStatus()
		}
		switch strings.ToLower(args[1]) {
		case "clear":
			return r.handleCacheClear(args[2:])
		case "status":
			return r.handleStatus()
		case "stats":
			return r.handleCacheStats()
		default:
			return r.handleUnknown(args[0] + " " + args[1])
		}
	case "status":
		return r.handleStatus()
	case "config":
		return r.handleConfig(args[1:])
	case "init":
		return r.handleInit(args[1:])
	case "eval":
		return r.handleEval(args[1:])
	case "explain":
		return r.handleExplain(args[1:])
	case "doctor":
		return r.handleDoctor(args[1:])
	default:
		return r.handleUnknown(args[0])
	}
}

func (r *Runner) handleConfig(args []string) (Action, int) {
	if len(args) == 0 {
		fmt.Fprintln(r.Stderr, "Error: config requires show, trust, or untrust")
		return ActionHandled, 1
	}
	switch strings.ToLower(args[0]) {
	case "show":
		return r.handleConfigShow()
	case "trust":
		return r.handleConfigTrust(args[1:])
	case "untrust":
		return r.handleConfigUntrust(args[1:])
	default:
		fmt.Fprintf(r.Stderr, "Error: unknown config command %q\n", args[0])
		return ActionHandled, 1
	}
}

func (r *Runner) handleConfigShow() (Action, int) {
	cwd, _ := os.Getwd()
	cfg := loadConfig(cwd)
	fmt.Fprintln(r.Stdout, "jev-guard effective configuration:")
	fmt.Fprintf(r.Stdout, "  User config:          %s\n", cfg.UserConfigPath)
	fmt.Fprintf(r.Stdout, "  Trust registry:       %s\n", trustRegistryPath())
	fmt.Fprintf(r.Stdout, "  Mode:                 %s (%s)\n", cfg.Mode, cfg.Sources["mode"])
	fmt.Fprintf(r.Stdout, "  Base URL:             %s (%s)\n", effectiveBaseURL(cfg.BaseURL), cfg.Sources["base_url"])
	fmt.Fprintf(r.Stdout, "  API key:              %s (%s)\n", configuredValue(cfg.APIKey), cfg.Sources["api_key"])
	fmt.Fprintf(r.Stdout, "  Model:                %s (%s)\n", effectiveValue(cfg.Model, "jev-latest"), cfg.Sources["model"])
	fmt.Fprintf(r.Stdout, "  Timeout:              %d ms (%s)\n", effectiveTimeout(cfg.TimeoutMs), cfg.Sources["timeout_ms"])
	fmt.Fprintf(r.Stdout, "  Fastpath enabled:     %t (%s)\n", cfg.IsFastpathEnabled(), cfg.Sources["fastpath_enabled"])
	fmt.Fprintf(r.Stdout, "  Context awareness:    %t (%s)\n", cfg.IsContextAwarenessEnabled(), cfg.Sources["context_awareness_enabled"])
	fmt.Fprintf(r.Stdout, "  Intent TTL:           %d minutes (%s)\n", int(cfg.IntentTTL()/time.Minute), cfg.Sources["intent_ttl_minutes"])
	fmt.Fprintf(r.Stdout, "  Judgment cache:       %t (%s)\n", cfg.IsJudgmentCacheEnabled(), cfg.Sources["judgment_cache_enabled"])
	fmt.Fprintf(r.Stdout, "  Judgment cache TTL:   %d seconds (%s)\n", int(cfg.JudgmentCacheTTL()/time.Second), cfg.Sources["judgment_cache_ttl_seconds"])
	fmt.Fprintf(r.Stdout, "  Judgment cache quota: %d entries (%s), %d bytes (%s)\n",
		cfg.JudgmentCacheMaxEntriesLimit(), cfg.Sources["judgment_cache_max_entries"],
		cfg.JudgmentCacheMaxBytesLimit(), cfg.Sources["judgment_cache_max_bytes"])
	fmt.Fprintf(r.Stdout, "  Taint mode:           %s (%s)\n", cfg.EffectiveTaintMode(), cfg.Sources["taint_mode"])
	fmt.Fprintf(r.Stdout, "  Antigravity transcript intent: %t (%s)\n", cfg.IsAntigravityTranscriptIntentEnabled(), cfg.Sources["antigravity_transcript_intent"])
	fmt.Fprintf(r.Stdout, "  Sensitive files:      %d patterns (%s)\n", len(cfg.SensitiveFiles), cfg.Sources["sensitive_files"])
	fmt.Fprintf(r.Stdout, "  Trusted commands:     %d prefixes (%s)\n", len(cfg.TrustedCommands), cfg.Sources["trusted_commands"])
	if file := config.FindProjectConfigInDirectory(cwd); file != "" {
		if info, err := inspectProjectConfig(file); err == nil {
			trustState := "not trusted"
			if info.Trusted {
				trustState = "trusted for this exact SHA-256"
			}
			fmt.Fprintf(r.Stdout, "  Project config:       %s (%s)\n", info.ConfigPath, trustState)
			if info.TrustIssue != "" {
				fmt.Fprintf(r.Stdout, "  Trust registry:       %s\n", info.TrustIssue)
			}
			if len(info.IgnoredKeys) > 0 {
				fmt.Fprintf(r.Stdout, "  Ignored project keys: %s\n", strings.Join(info.IgnoredKeys, ", "))
			}
		}
	}
	for _, diagnostic := range cfg.Diagnostics {
		fmt.Fprintf(r.Stderr, "jev-guard: %s\n", diagnostic)
	}
	return ActionHandled, 0
}

func (r *Runner) handleConfigTrust(args []string) (Action, int) {
	info, err := inspectCLIProjectConfig(args)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: %v\n", err)
		return ActionHandled, 1
	}
	record, note := proposeTrustRecord(info)
	printTrustProposal(r.Stdout, info, record, note)
	return ActionHandled, 0
}

func (r *Runner) handleConfigUntrust(args []string) (Action, int) {
	info, err := inspectCLIProjectConfig(args)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error: %v\n", err)
		return ActionHandled, 1
	}
	fmt.Fprintf(r.Stdout, "Project config: %s\nProject root: %s\n", info.ConfigPath, info.ProjectRoot)
	if info.Trusted {
		fmt.Fprintf(r.Stdout, "Current digest %s is trusted. Remove the registry entries listed below to revoke it.\n", info.SHA256)
	} else {
		fmt.Fprintln(r.Stdout, "Current digest is not trusted. Remove any registry entry with this project_root and config_path to revoke older digests.")
	}
	if len(info.TrustMatches) > 0 {
		fmt.Fprintln(r.Stdout, "Registry entries that apply to this config file (remove each one to revoke trust for every spelling of this path):")
		for _, match := range info.TrustMatches {
			fmt.Fprintf(r.Stdout, "  project_root=%s config_path=%s sha256=%s%s\n", match.ProjectRoot, match.ConfigPath, match.SHA256, canonicalSuffix(match))
		}
	}
	for _, hint := range trustAliasHints(info, false) {
		fmt.Fprintln(r.Stdout, hint)
	}
	fmt.Fprintf(r.Stdout, "Trust registry: %s\n", trustRegistryPath())
	fmt.Fprintln(r.Stdout, "This command does not edit user-owned files; edit the registry manually to revoke trust.")
	return ActionHandled, 0
}

// trustAliasHints describes registry records that name the same config file under another
// spelling but do not apply to this one: a record without "canonical": true is bound to its
// exact spelling, and a canonical record applies only while its path is reached without a
// symlink or junction. The hint only explains why an approval appears to have no effect and
// which record to remove. With suggestTrust, it also says how to approve this config; config
// untrust omits that because the user is revoking.
func trustAliasHints(info *config.ProjectConfigInfo, suggestTrust bool) []string {
	hints := make([]string, 0, len(info.TrustAliases))
	for _, alias := range info.TrustAliases {
		digest := "an older digest"
		if alias.SHA256 == info.SHA256 {
			digest = "the current digest"
		}
		reason := "it has no \"canonical\": true, so it applies only to that exact spelling"
		if alias.Canonical {
			reason = "its path goes through a symlink or junction, or could not be checked without following one"
		}
		hint := fmt.Sprintf(
			"Registry entry for another spelling of this path: %s (%s). It does not apply to %s because %s; remove that entry to revoke it",
			alias.ConfigPath, digest, info.ConfigPath, reason)
		if suggestTrust {
			hint += fmt.Sprintf(", or run `jev-guard config trust %s` and add the printed record", shellQuoteArg(info.ConfigPath, runtime.GOOS))
		}
		hints = append(hints, hint+".")
	}
	if info.TrustAliasCheckSkipped {
		hints = append(hints, "Skipped the registry lookups that check the filesystem because they did not finish in time; a registry entry may point to an unreachable location. Only entries without \"canonical\": true for this exact path were honored, so the entries listed here may be incomplete.")
	}
	return hints
}

// legacyTrustHint notes that the current digest is trusted only through records without
// "canonical": true, which stay bound to a path string rather than a directory.
func legacyTrustHint(info *config.ProjectConfigInfo) string {
	if !info.Trusted {
		return ""
	}
	for _, match := range info.TrustMatches {
		if match.SHA256 == info.SHA256 && match.Canonical {
			return ""
		}
	}
	return fmt.Sprintf("Trusted through a registry entry without \"canonical\": true, which is bound to the exact path %s and is not checked for symlinks or junctions. Run `jev-guard config trust %s` and replace it with the printed record for the stronger binding.", info.ConfigPath, shellQuoteArg(info.ConfigPath, runtime.GOOS))
}

func canonicalSuffix(record config.ProjectConfigTrust) string {
	if record.Canonical {
		return " canonical=true"
	}
	return ""
}

// shellQuoteArg quotes a path so a suggested command can be pasted into a shell as a
// single argument. Plain paths stay unquoted. Windows paths use double quotes (cmd and
// PowerShell); other systems use POSIX single quotes.
func shellQuoteArg(arg, goos string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\n'\"`$&|;<>()*?[]{}!#%^") {
		return arg
	}
	if goos == "windows" {
		return `"` + strings.ReplaceAll(arg, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func inspectCLIProjectConfig(args []string) (*config.ProjectConfigInfo, error) {
	path := ""
	if len(args) > 0 {
		path = args[0]
	} else if cwd, err := os.Getwd(); err == nil {
		path = config.FindProjectConfigInDirectory(cwd)
	}
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("no project config found; pass a config file or directory path")
	}
	return inspectProjectConfig(path)
}

func printTrustProposal(out io.Writer, info *config.ProjectConfigInfo, record config.ProjectConfigTrust, note string) {
	entry, _ := json.MarshalIndent(record, "", "  ")
	fmt.Fprintf(out, "Project config: %s\n", info.ConfigPath)
	fmt.Fprintf(out, "Project root: %s\nSHA-256: %s\n", info.ProjectRoot, info.SHA256)
	fmt.Fprintf(out, "Additive sensitive_files: %v\n", info.SensitiveFiles)
	if info.TrustIssue != "" {
		fmt.Fprintf(out, "Existing trust registry status: %s\n", info.TrustIssue)
	}
	if len(info.IgnoredKeys) > 0 {
		fmt.Fprintf(out, "Ignored project keys: %s\n", strings.Join(info.IgnoredKeys, ", "))
	}
	if record.Canonical {
		fmt.Fprintf(out, "The record names the real directory %s and is marked \"canonical\": true. It applies to every spelling of that directory, but only while %s is reached without any symlink or junction.\n", record.ProjectRoot, record.ConfigPath)
	} else if note != "" {
		fmt.Fprintf(out, "The record applies only to the exact path %s: %s.\n", record.ConfigPath, note)
	}
	fmt.Fprintf(out, "Trust record to add to %s:\n%s\n", trustRegistryPath(), entry)
	fmt.Fprintln(out, "The registry is user-owned. Review the file and add this record manually; this command does not grant trust.")
}

func configuredValue(value string) string {
	if value == "" {
		return "not configured"
	}
	return "configured"
}

func effectiveValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func effectiveTimeout(timeoutMs int) int {
	if timeoutMs <= 0 {
		return 1500
	}
	return timeoutMs
}

func effectiveBaseURL(value string) string {
	if value == "" {
		return "https://api.typesafe.ai/v1/systemone"
	}
	return value
}

func (r *Runner) printVersion() (Action, int) {
	if Commit != "none" && Date != "unknown" {
		fmt.Fprintf(r.Stdout, "jev-guard version %s (commit: %s, built: %s)\n", Version, Commit, Date)
	} else {
		fmt.Fprintf(r.Stdout, "jev-guard version %s\n", Version)
	}
	return ActionHandled, 0
}

func (r *Runner) printHelp() (Action, int) {
	fmt.Fprintln(r.Stdout, helpMessage())
	return ActionHandled, 0
}

func (r *Runner) handleTerminal() (Action, int) {
	fmt.Fprintln(r.Stdout, helpMessage())
	fmt.Fprintln(r.Stdout, "Notice: jev-guard expects tool call payload JSON on standard input.")
	fmt.Fprintln(r.Stdout, "Run 'jev-guard --help' for usage, or pipe a JSON payload: cat payload.json | jev-guard")
	return ActionHandled, 0
}

func (r *Runner) handleUnknown(arg string) (Action, int) {
	fmt.Fprintf(r.Stderr, "Error: unrecognized flag or command: %s\n\n", arg)
	fmt.Fprintln(r.Stderr, helpMessage())
	return ActionHandled, 1
}

func (r *Runner) handleIngest(args []string) (Action, int) {
	var sessionID string
	var turnID int
	var turnKey string
	var turnUnusable bool
	var prompt string

	for i := 0; i < len(args); i++ {
		if val, ok := parseFlagValue(args, &i, "-s", "--session", "--session-id", "--session_id"); ok {
			sessionID = val
			continue
		}
		if val, ok := parseFlagValue(args, &i, "--turn-key", "--turn_key"); ok {
			turnKey = val
			turnUnusable = strings.TrimSpace(val) == ""
			continue
		}
		if val, ok := parseFlagValue(args, &i, "-t", "--turn", "--turn-id", "--turn_id"); ok {
			fmt.Sscanf(val, "%d", &turnID)
			continue
		}
		if val, ok := parseFlagValue(args, &i, "-p", "--prompt"); ok {
			prompt = val
			continue
		}
	}

	// If prompt not provided in CLI flags, attempt to read piped JSON from Stdin
	if prompt == "" && r.Stdin != nil {
		if r.IsTerminal != nil && r.IsTerminal() {
			return r.failIngest(sessionID, "Error: ingest requires a non-empty prompt via --prompt or piped JSON payload on stdin")
		}
		stdinBytes, err := io.ReadAll(r.Stdin)
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error reading stdin: %v\n", err)
		} else if len(strings.TrimSpace(string(stdinBytes))) > 0 {
			parsedState, parseErr := harness.ParseIngestPayload(stdinBytes)
			if parseErr != nil {
				fmt.Fprintf(r.Stderr, "Error parsing ingest payload: %v (received: %q)\n", parseErr, string(stdinBytes))
			} else if parsedState != nil {
				if sessionID == "" {
					sessionID = parsedState.SessionID
				}
				if turnID == 0 {
					turnID = parsedState.TurnID
				}
				if turnKey == "" && !turnUnusable {
					turnKey = parsedState.TurnKey
					turnUnusable = parsedState.TurnUnusable
				}
				if prompt == "" {
					prompt = parsedState.Prompt
				}
			}
		}
	}

	if strings.TrimSpace(prompt) == "" {
		return r.failIngest(sessionID, "Error: ingest requires a non-empty prompt via --prompt or piped JSON payload on stdin")
	}

	if sessionID == "" {
		sessionID = "default"
	}

	state := &session.SessionState{
		SessionID:    sessionID,
		TurnID:       turnID,
		TurnKey:      turnKey,
		TurnUnusable: turnUnusable,
		Prompt:       prompt,
	}

	if err := session.SaveSession(state); err != nil {
		fmt.Fprintf(r.Stderr, "Error: failed to save session intent: %v\n", err)
		return ActionHandled, 1
	}

	// Write confirmation to Stderr so stdout remains empty and does not pollute Claude Code prompts
	if session.IsNegativeIntent(prompt) {
		fmt.Fprintf(r.Stderr, "Abort signal recorded for session '%s' (active intent cancelled)\n", sessionID)
	} else {
		if turnKey != "" {
			fmt.Fprintf(r.Stderr, "Session intent recorded for session '%s' (turn: %s)\n", sessionID, turnKey)
		} else {
			fmt.Fprintf(r.Stderr, "Session intent recorded for session '%s' (turn: %d)\n", sessionID, turnID)
		}
	}

	return ActionHandled, 0
}

// failIngest reports an ingest that recorded no prompt and returns exit code 1. When
// the target session is known (from -s, the parsed payload, or "default" for a valid
// payload without a session ID), it first clears that session's positive intent, so
// the previous prompt's intent does not carry over to the prompt that was lost. An
// abort, a taint, and an unreadable session file are kept.
func (r *Runner) failIngest(sessionID, message string) (Action, int) {
	fmt.Fprintln(r.Stderr, message)
	if sessionID == "" {
		return ActionHandled, 1
	}
	if err := session.ClearPositiveIntent(sessionID); err != nil {
		fmt.Fprintf(r.Stderr, "Error: failed to clear previous intent for session '%s': %v\n", sessionID, err)
	}
	return ActionHandled, 1
}

func (r *Runner) handleCacheClear(args []string) (Action, int) {
	judgmentsOnly := false
	hasAll := false
	hasSession := false
	for i := 0; i < len(args); i++ {
		if _, ok := parseFlagValue(args, &i, "-s", "--session", "--session-id", "--session_id"); ok {
			hasSession = true
			continue
		}
		switch strings.ToLower(args[i]) {
		case "-j", "--judgments":
			judgmentsOnly = true
		case "-a", "--all":
			hasAll = true
		default:
			fmt.Fprintf(r.Stderr, "Error: unknown flag for cache clear: %s\n", args[i])
			fmt.Fprintln(r.Stderr, "Usage: jev-guard cache clear [--session <id> | --all | --judgments]")
			return ActionHandled, 1
		}
	}
	if judgmentsOnly {
		if hasAll || hasSession {
			fmt.Fprintln(r.Stderr, "Error: --judgments cannot be combined with --all or --session (use --all to clear both sessions and cached judgments)")
			fmt.Fprintln(r.Stderr, "Usage: jev-guard cache clear [--session <id> | --all | --judgments]")
			return ActionHandled, 1
		}
		removed, err := judgmentcache.Clear()
		if err != nil {
			fmt.Fprintf(r.Stderr, "Error: failed to clear judgment cache: %v\n", err)
			return ActionHandled, 1
		}
		fmt.Fprintf(r.Stdout, "Judgment cache cleared (%d entries removed)\n", removed)
		return ActionHandled, 0
	}
	return r.handleClearIntent(args)
}

func (r *Runner) handleCacheStats() (Action, int) {
	var cfg *config.Config
	judgmentTTL := judgmentcache.MaxTTL
	if cwd, cwdErr := os.Getwd(); cwdErr == nil {
		cfg = loadConfig(cwd)
		judgmentTTL = cfg.JudgmentCacheTTL()
	}
	stats, err := judgmentcache.Stats(judgmentTTL)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error reading judgment cache: %v\n", err)
		return ActionHandled, 1
	}
	fmt.Fprintln(r.Stdout, "jev-guard judgment cache:")
	fmt.Fprintf(r.Stdout, "  Directory:       %s\n", stats.Dir)
	if cfg != nil {
		fmt.Fprintf(r.Stdout, "  Enabled:         %t (%s)\n", cfg.IsJudgmentCacheEnabled(), cfg.Sources["judgment_cache_enabled"])
		fmt.Fprintf(r.Stdout, "  TTL:             %d seconds (%s)\n", int(cfg.JudgmentCacheTTL()/time.Second), cfg.Sources["judgment_cache_ttl_seconds"])
		fmt.Fprintf(r.Stdout, "  Max Entries:     %d (%s)\n", cfg.JudgmentCacheMaxEntriesLimit(), cfg.Sources["judgment_cache_max_entries"])
		fmt.Fprintf(r.Stdout, "  Max Bytes:       %d (%s)\n", cfg.JudgmentCacheMaxBytesLimit(), cfg.Sources["judgment_cache_max_bytes"])
	}
	fmt.Fprintf(r.Stdout, "  Total Entries:   %d\n", stats.TotalEntries)
	fmt.Fprintf(r.Stdout, "  Active Entries:  %d\n", stats.ActiveEntries)
	fmt.Fprintf(r.Stdout, "  Expired Entries: %d\n", stats.ExpiredEntries)
	if stats.CorruptEntries > 0 {
		fmt.Fprintf(r.Stdout, "  Corrupt Entries: %d\n", stats.CorruptEntries)
	}
	fmt.Fprintf(r.Stdout, "  Total Size:      %d bytes\n", stats.TotalBytes)
	return ActionHandled, 0
}

func (r *Runner) handleClearIntent(args []string) (Action, int) {
	var sessionID string
	clearAll := false

	for i := 0; i < len(args); i++ {
		if val, ok := parseFlagValue(args, &i, "-s", "--session", "--session-id", "--session_id"); ok {
			sessionID = val
			continue
		}
		switch strings.ToLower(args[i]) {
		case "-a", "--all":
			clearAll = true
		}
	}

	if sessionID == "" && !clearAll && r.Stdin != nil && (r.IsTerminal == nil || !r.IsTerminal()) {
		sessionID = r.sessionFromStdin()
	}

	if sessionID == "" && !clearAll {
		fmt.Fprintln(r.Stderr, "Error: clear-intent requires --session <id>, a hook payload on stdin, or --all to clear every session")
		fmt.Fprintln(r.Stderr, "Usage: jev-guard clear-intent [--session <id> | --all]")
		return ActionHandled, 1
	}

	if sessionID != "" && !clearAll {
		if err := session.ClearSession(sessionID); err != nil {
			fmt.Fprintf(r.Stderr, "Error: failed to clear session: %v\n", err)
			return ActionHandled, 1
		}
		fmt.Fprintf(r.Stdout, "Session intent cleared for session '%s'\n", sessionID)
		return ActionHandled, 0
	}

	if err := session.ClearAllSessions(); err != nil {
		fmt.Fprintf(r.Stderr, "Error: failed to clear all sessions: %v\n", err)
		return ActionHandled, 1
	}
	fmt.Fprintln(r.Stdout, "All active session intents cleared")
	return ActionHandled, 0
}

// stdinReadTimeout bounds how long hook-payload reads wait, so a never-closed
// inherited stdin cannot hang end-turn or clear-intent. Tests may override it.
var stdinReadTimeout = 3 * time.Second

// readAllWithTimeout reads rd to EOF, giving up after timeout.
func readAllWithTimeout(rd io.Reader, timeout time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(rd)
		ch <- result{data, err}
	}()
	select {
	case res := <-ch:
		return res.data, res.err
	case <-time.After(timeout):
		return nil, fmt.Errorf("timed out after %s waiting for stdin", timeout)
	}
}

// sessionFromStdin reads a hook payload from stdin and returns its session ID.
// It returns "" for empty, unreadable, or invalid payloads.
func (r *Runner) sessionFromStdin() string {
	stdinBytes, err := readAllWithTimeout(r.Stdin, stdinReadTimeout)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error reading stdin: %v\n", err)
		return ""
	}
	if len(strings.TrimSpace(string(stdinBytes))) == 0 {
		return ""
	}
	parsed, err := harness.ParseIngestPayload(stdinBytes)
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error parsing hook payload: %v\n", err)
		return ""
	}
	if parsed == nil {
		return ""
	}
	return parsed.SessionID
}

// handleEndTurn clears the stored prompt intent of exactly one session but
// leaves an aborted session (abort flag) in place so background work stays
// held. It is meant for Claude Code's Stop hook: stdout stays empty,
// diagnostics go to stderr, and failures here do not block stopping.
func (r *Runner) handleEndTurn(args []string) (Action, int) {
	var sessionID string
	for i := 0; i < len(args); i++ {
		if val, ok := parseFlagValue(args, &i, "-s", "--session", "--session-id", "--session_id"); ok {
			sessionID = val
		}
	}

	if sessionID == "" && r.Stdin != nil && (r.IsTerminal == nil || !r.IsTerminal()) {
		sessionID = r.sessionFromStdin()
	}
	if sessionID == "" {
		return ActionHandled, 0
	}

	// Apply the configured TTL so LoadSession does not expire a session early.
	if cwd, err := os.Getwd(); err == nil {
		session.SetSessionTTL(loadConfig(cwd).IntentTTL())
	}
	// A recorded "stop" must keep holding background work after the reply ends;
	// it expires via the TTL or is replaced by the next ingested prompt.
	// If the state cannot be read, the abort status is unknown, so the file
	// is kept rather than risk deleting a recorded stop. EndTurn checks and
	// clears under the session lock, so a concurrent abort is never lost.
	aborted, err := session.EndTurn(sessionID)
	// Remove files left by abandoned sessions. Rate-limited, non-blocking,
	// and never fails the hook.
	session.MaybeSweep()
	if err != nil {
		fmt.Fprintf(r.Stderr, "jev-guard: end-turn kept session '%s': %v\n", sessionID, err)
		return ActionHandled, 0
	}
	if aborted {
		fmt.Fprintf(r.Stderr, "jev-guard: end-turn kept abort flag for session '%s'\n", sessionID)
		return ActionHandled, 0
	}
	fmt.Fprintf(r.Stderr, "Session intent ended for session '%s'\n", sessionID)
	return ActionHandled, 0
}

func (r *Runner) handleStatus() (Action, int) {
	transcriptIntent := "unknown"
	judgmentTTL := judgmentcache.MaxTTL
	if cwd, err := os.Getwd(); err == nil {
		cfg := loadConfig(cwd)
		session.SetSessionTTL(cfg.IntentTTL())
		judgmentTTL = cfg.JudgmentCacheTTL()
		transcriptIntent = "off"
		if cfg.IsAntigravityTranscriptIntentEnabled() {
			transcriptIntent = "on"
		}
		transcriptIntent += " (" + cfg.Sources["antigravity_transcript_intent"] + ")"
	}
	homeDir := session.GetJevguardDir()
	sessionsDir := session.GetSessionsDir()

	scan, err := session.ScanSessions()
	if err != nil {
		fmt.Fprintf(r.Stderr, "Error reading sessions: %v\n", err)
		return ActionHandled, 1
	}
	session.MaybeSweep()

	fmt.Fprintln(r.Stdout, "jev-guard status:")
	fmt.Fprintf(r.Stdout, "  Home Directory:     %s\n", homeDir)
	fmt.Fprintf(r.Stdout, "  Sessions Directory: %s\n", sessionsDir)
	if stats, statsErr := judgmentcache.Stats(judgmentTTL); statsErr == nil {
		fmt.Fprintf(r.Stdout, "  Judgment Cache:     %d active, %d expired (%d bytes) in %s\n",
			stats.ActiveEntries, stats.ExpiredEntries, stats.TotalBytes, stats.Dir)
	} else {
		fmt.Fprintf(r.Stdout, "  Judgment Cache:     unavailable (%v)\n", statsErr)
	}
	fmt.Fprintf(r.Stdout, "  Antigravity transcript intent: %s\n", transcriptIntent)
	fmt.Fprintf(r.Stdout, "  Active Sessions:    %d\n", len(scan.Active))
	if len(scan.Unreadable) > 0 {
		fmt.Fprintf(r.Stdout, "  Unreadable Sessions: %d (tool calls in these sessions are held)\n", len(scan.Unreadable))
	}

	for _, s := range scan.Active {
		status := "Active"
		if s.Aborted {
			status = "Aborted"
		}
		promptPreview := s.Prompt
		if len(promptPreview) > 60 {
			promptPreview = promptPreview[:57] + "..."
		}
		turn := strconv.Itoa(s.TurnID)
		if s.TurnKey != "" {
			turn = s.TurnKey
		}
		fmt.Fprintf(r.Stdout, "  - [%s] Status: %s, Turn: %s, Updated: %s\n",
			s.SessionID, status, turn, s.UpdatedAt.Format("15:04:05"))
		if promptPreview != "" {
			fmt.Fprintf(r.Stdout, "    Prompt: %q\n", promptPreview)
		}
		if s.Tainted && s.TaintSource != nil {
			fmt.Fprintf(r.Stdout, "    Tainted: by %s at %s\n", s.TaintSource.ToolName, s.TaintSource.At.Format("15:04:05"))
		} else if s.Tainted {
			fmt.Fprintln(r.Stdout, "    Tainted: yes")
		}
	}
	for _, u := range scan.Unreadable {
		fmt.Fprintf(r.Stdout, "  - [%s] Status: Unreadable, Error: %v\n", u.FileName, u.Err)
	}

	return ActionHandled, 0
}

func helpMessage() string {
	return `jev-guard - High-speed, cross-agent safety gate plugin

Usage:
  jev-guard [command] [flags]
  <payload-json> | jev-guard

Commands:
  init            Configure agent hooks in the current project
  ingest          Ingest active user prompt/intent into session cache
  end-turn        Clear the session intent when a reply ends (Claude Code / Codex Stop hook)
  clear-intent    Clear active user intent for one session (--all for every session and judgment cache)
  cache stats     Inspect semantic judgment cache statistics
  cache clear     Clear session intents (--session <id> | --all) or cached judgments (--judgments)
  eval            Simulate how a tool call would be judged (--cmd, --tool/--target, --payload; --offline, --explain, --json)
  explain         Shorthand for 'eval --explain': show every pipeline stage for a simulated call
  status          Display active sessions and jev-guard environment status
  doctor          Diagnose environment, network, and hook setup (--offline skips network)
  config show     Show effective policy and its source without printing secrets
  config trust    Print a digest-bound registry record for manual user approval
  config untrust  Show which user registry entry to remove to revoke trust

Flags:
  -h, --help       Show help and usage information
  -v, --version    Show version information

Ingest Flags:
  -s, --session <id>   Session / Conversation ID (defaults to "default")
  -t, --turn <num>     Turn / Invocation sequence number
      --turn-key <id>  Opaque string turn ID (Codex turn_id) for exact turn scoping
  -p, --prompt <text>  Active user prompt text (or pipe payload JSON via stdin)

Eval Flags:
  --cmd <command>      Simulate a Bash tool call
  --tool <name>        Simulate a call to this tool (requires --target)
  --target <path>      Target path for --tool
  --payload <file>     Raw hook JSON payload (any harness; '-' for stdin)
  --cwd <dir>          Working directory (defaults to current directory)
  --intent <text>      Simulate the user's prompt (a stop/cancel prompt simulates an abort)
  --offline            Skip the TypeSafe network call
  --explain            Show every pipeline stage
  --json               Machine-readable output
  Values may be given as --flag value or --flag=value; use --cmd=VALUE for values starting with --.
  Boolean flags accept =true/=false. Each flag may be given once.
  Exit code is 0 whenever evaluation succeeded (any decision), 2 on usage errors.

Clear-Intent Flags:
  -s, --session <id>   Session ID to clear (or pipe a hook payload via stdin)
  -a, --all            Clear all active session caches (required to clear everything)

End-Turn Flags:
  -s, --session <id>   Session ID to end (or pipe the Stop hook payload via stdin)

Description:
  jev-guard intercepts AI agent tool calls from Claude Code, Codex CLI,
  and Antigravity. It reads tool call payloads from standard input (stdin)
  and outputs evaluation verdicts (ALLOW, ASK, or DENY).

  With context awareness enabled, jev-guard can ingest active user prompts
  via 'jev-guard ingest' (invoked by Claude Code's UserPromptSubmit hook)
  to authorize explicitly requested operations and prevent false denials.
  The intent is scoped to a single reply: Claude Code's Stop hook runs
  'jev-guard end-turn' to clear it, with intent_ttl_minutes as a backstop.`
}

// parseFlagValue extracts the value for a given flag either from --flag=value or from a separate next argument.
func parseFlagValue(args []string, i *int, flagNames ...string) (string, bool) {
	arg := args[*i]
	lower := strings.ToLower(arg)

	for _, name := range flagNames {
		lowerName := strings.ToLower(name)
		if lower == lowerName {
			if *i+1 < len(args) {
				*i++
				return strings.Trim(args[*i], `"'`), true
			}
			return "", true
		}
		prefix := lowerName + "="
		if strings.HasPrefix(lower, prefix) {
			rawVal := arg[len(prefix):]
			return strings.Trim(rawVal, `"'`), true
		}
	}
	return "", false
}

// handleEval delegates to the injected eval implementation.
func (r *Runner) handleEval(args []string) (Action, int) {
	return r.delegate("eval", r.Eval, args)
}

// handleExplain delegates to the injected explain implementation.
func (r *Runner) handleExplain(args []string) (Action, int) {
	return r.delegate("explain", r.Explain, args)
}

func (r *Runner) delegate(name string, impl func([]string, io.Reader, io.Writer, io.Writer) int, args []string) (Action, int) {
	if impl == nil {
		return r.handleUnknown(name)
	}
	stdin := r.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	return ActionHandled, impl(args, stdin, r.Stdout, r.Stderr)
}
