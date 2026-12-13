package policy

import (
	"regexp"
	"strings"

	"jev-guard/internal/shell"
	"jev-guard/pkg/harness"
)

// outboundTools are tool names whose only purpose is a network request. Their
// arguments (URL, query string, prompt) can carry data off the machine.
var outboundTools = map[string]bool{
	"webfetch": true, "websearch": true, "read_url_content": true, "search_web": true,
}

// IsOutboundTool reports whether a tool's only purpose is a network request, so
// its target is a URL rather than a local path.
func IsOutboundTool(toolName string) bool {
	return outboundTools[strings.ToLower(toolName)]
}

// egressCommands are programs that send data to another host. Matching is on
// any command word (basename, lowercased, ".exe" stripped), not only the first,
// so wrappers such as `sudo curl` or `env X=1 wget` still count.
var egressCommands = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
	"telnet": true, "ssh": true, "scp": true, "sftp": true, "ftp": true, "tftp": true,
	"rsync": true, "rclone": true, "http": true, "https": true, "xh": true, "aria2c": true,
	"mail": true, "mailx": true, "sendmail": true, "gh": true, "aws": true, "gsutil": true,
	"gcloud": true, "az": true, "s3cmd": true, "invoke-webrequest": true,
	"invoke-restmethod": true, "iwr": true, "irm": true, "bitsadmin": true,
	"send-mailmessage": true, "start-bitstransfer": true, "certutil": true,
}

// egressSubcommands are subcommands that publish data to a remote. They match
// alongside their program because Reader.Read deduplicates words across readings
// and cannot preserve the position of a repeated subcommand.
var egressSubcommands = map[string][]string{
	"push": {"git"}, "send-email": {"git"}, "publish": {"npm", "pnpm", "yarn", "cargo"},
}

// Recognize literal default words without evaluating shell variables.
var parameterDefault = regexp.MustCompile(`\$\{[a-zA-Z_][a-zA-Z_0-9]*:?[=-]([^{}[:space:]]+)\}`)

// Recognize shell parameter expansions (${...}, $NAME, and the positional and special
// parameters $1, $@, $*, $#, $?, $$, $!, $-) where unquoted field splitting can separate
// adjacent command words (e.g. curl${IFS}-T or, after set -- ' ', curl$1-T).
var parameterExpansion = regexp.MustCompile(`\$\{[^{}]*\}|\$(?:[a-zA-Z_][a-zA-Z_0-9]*|[0-9@*#?$!-])`)

// egressMarkers are substrings that indicate a network endpoint or an inline
// network client (interpreter one-liners, PowerShell .NET clients, bash /dev/tcp).
var egressMarkers = []string{
	"://", "/dev/tcp/", "/dev/udp/", "net.webclient", "system.net.", "urllib", "requests.",
	"http.client", "socket", "fetch(", "net/http", "-urlcache",
}

// IsEgressCall reports whether a tool call can send data to another host. It is
// a deterministic, deliberately over-inclusive local heuristic: a false positive
// can require confirmation for intent-authorized credential access or an action
// in a tainted session.
// It is not a complete exfiltration detector; an obfuscated command can evade it.
func IsEgressCall(call *harness.NormalizedToolCall) bool {
	if call == nil {
		return false
	}
	// MCP servers may forward any argument off the machine, in every harness.
	// An Antigravity MCP call counts by its tool name even when its MCP
	// fields could not be normalized.
	if IsOutboundTool(call.ToolName) || call.MCP != nil || harness.IsMCPTool(call.ToolName) ||
		(call.Harness == harness.HarnessAntigravity && harness.IsAntigravityMCPTool(call.ToolName)) {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(call.TargetPath))
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return true
	}
	return isEgressCommand(call.Command)
}

func hasEgressMarker(text string) bool {
	lower := strings.ToLower(text)
	for _, marker := range egressMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// isShellOperator reports the characters that end a word in a POSIX shell or start an
// assignment value, which a brace pattern can still hold, as in true;eval{,}.
func isShellOperator(r rune) bool { return strings.ContainsRune(";|&<>()`=:", r) }

func isBrace(r rune) bool { return r == '{' || r == '}' }

func recordBraceSplit(seen map[string]bool, token string) {
	if token == "" {
		return
	}
	seen[shell.ProgramName(token)] = true
	if strings.ContainsAny(token, "{}") {
		for _, part := range strings.FieldsFunc(token, isBrace) {
			seen[shell.ProgramName(part)] = true
		}
	}
}

func recordEgressWords(seen map[string]bool, raw string) {
	seen[shell.ProgramName(raw)] = true
	if strings.ContainsRune(raw, '$') {
		for _, match := range parameterDefault.FindAllStringSubmatch(raw, -1) {
			seen[shell.ProgramName(match[1])] = true
		}
		for _, part := range parameterExpansion.Split(raw, -1) {
			recordBraceSplit(seen, part)
		}
		// An expansion containing whitespace (e.g. curl${IFS:- }) can be split across
		// tokens before its closing brace; keep the prefix before "${".
		if i := strings.Index(raw, "${"); i > 0 && !strings.ContainsRune(raw[i:], '}') {
			recordBraceSplit(seen, raw[:i])
		}
		return
	}
	if strings.ContainsAny(raw, "{}") {
		// Compact PowerShell script blocks and conditionals (e.g. {git push}else{...})
		// can leave braces attached to or inside a word.
		for _, part := range strings.FieldsFunc(raw, isBrace) {
			seen[shell.ProgramName(part)] = true
		}
	}
}

func isEgressCommand(command string) bool {
	if strings.TrimSpace(command) == "" {
		return false
	}
	if hasEgressMarker(command) {
		return true
	}
	if len(command) > shell.MaxCommandBytes {
		return true
	}
	reader := shell.NewReader()
	words, patterns := reader.Read(command, false)
	if reader.Incomplete() != "" {
		return true
	}
	seen := map[string]bool{}
	// Bound both the number and size of alternatives. Ask on unsupported
	// sequences or budget exhaustion instead of trusting a partial reading.
	remaining := 64
	for _, pattern := range patterns {
		if !strings.Contains(pattern, "{") {
			continue
		}
		if len(pattern) > 4096 || shell.BraceSequence.MatchString(pattern) {
			return true
		}
		alternatives, ok := shell.ExpandBraces(pattern, remaining)
		if !ok {
			return true
		}
		remaining -= len(alternatives)
		// The reader looks into eval, sh -c and the like only when they are spelled out,
		// so a brace-spelled one hides the command it runs.
		for _, alternative := range alternatives {
			for _, part := range append(strings.FieldsFunc(alternative, isShellOperator), alternative) {
				if shell.IsCommandRunner(shell.ProgramName(strings.Trim(part, "{}"))) {
					return true
				}
			}
		}
		words = append(words, alternatives...)
	}
	for _, raw := range words {
		if hasEgressMarker(raw) {
			return true
		}
		recordEgressWords(seen, raw)
	}
	for w := range seen {
		if egressCommands[w] {
			return true
		}
		for _, program := range egressSubcommands[w] {
			if seen[program] {
				return true
			}
		}
	}
	return false
}
