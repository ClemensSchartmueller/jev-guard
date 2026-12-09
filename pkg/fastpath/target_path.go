package fastpath

import (
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"

	"jev-guard/pkg/harness"
	"jev-guard/pkg/policy"
)

// CheckUnverifiedArguments holds calls with ambiguous commands, unverified
// patches, or local paths without a workspace. It also runs without fastpath.
func CheckUnverifiedArguments(call *harness.NormalizedToolCall) *harness.EvaluationResult {
	var reason string
	if call.ConflictingCommands {
		reason = "Command cannot be verified: tool arguments specify different commands"
	} else if call.PatchTargetsUnverified {
		reason = "Patch targets cannot be verified at the working directory"
	} else if call.MCP != nil && call.MCP.ArgumentsUnverified {
		reason = "MCP arguments cannot be verified: the argument scan reached a work limit"
	} else if call.NoWorkspaceRoot {
		if contained, local := rootlessBoundary(call); local || !contained && hasLocalPathArgument(call.RawArgs, false) {
			reason = "Workspace boundaries cannot be resolved: the harness reported no workspace root"
		}
	}
	if reason == "" {
		return nil
	}
	return &harness.EvaluationResult{
		Decision:   harness.DecisionAsk,
		Reason:     reason,
		Source:     "fastpath_boundary",
		Confidence: 1.0,
	}
}

// rootlessBoundary classifies known tools and normalized local arguments.
// Other calls need the raw argument check before they can reach the judge.
func rootlessBoundary(call *harness.NormalizedToolCall) (contained, local bool) {
	if call.AgentCwd || strings.TrimSpace(call.Command) != "" {
		return false, true
	}
	for _, target := range call.Targets() {
		if !IsNetworkTarget(call.ToolName, target) {
			return false, true
		}
	}
	return policy.IsOutboundTool(call.ToolName) || call.ToolName == "search_web" || call.ToolName == "task_boundary", false
}

func hasLocalPathArgument(value interface{}, pathField bool) bool {
	switch v := value.(type) {
	case map[string]interface{}:
		for key, item := range v {
			// A basename also looks like a path when the field names one.
			namedPath := slices.Contains(harness.PathArgKeys, key)
			switch strings.ToLower(key) {
			case "file", "files", "paths", "directories", "targetdirectories":
				namedPath = true
			}
			if hasLocalPathArgument(item, namedPath) {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if hasLocalPathArgument(item, pathField) {
				return true
			}
		}
	case []string:
		for _, item := range v {
			if hasLocalPathArgument(item, pathField) {
				return true
			}
		}
	case string:
		p := strings.TrimSpace(v)
		if strings.HasPrefix(strings.ToLower(p), "file:") || strings.HasPrefix(p, "~") ||
			len(p) >= 2 && isDriveLetter(p[0]) && p[1] == ':' {
			return true
		}
		if strings.Contains(p, "://") && strings.IndexFunc(p, unicode.IsSpace) == -1 {
			if u, err := url.Parse(p); err == nil && u.Scheme != "" && u.Host != "" {
				return false
			}
		}
		ext := path.Ext(p)
		return pathField && p != "" || strings.ContainsAny(p, "/\\") || p == "." || p == ".." ||
			len(ext) > 1 && strings.IndexFunc(ext, unicode.IsSpace) == -1
	}
	return false
}

// IsNetworkTarget reports whether an outbound-only tool names a network URL.
// Unescaped whitespace leaves the target unverifiable.
func IsNetworkTarget(tool, target string) bool {
	return policy.IsOutboundTool(tool) && isURL(target) && strings.IndexFunc(target, unicode.IsSpace) == -1
}

// unverifiableTargetReason is reported when a tool target cannot be tied to the one path the
// tool will open, so no local check can vouch for it.
const unverifiableTargetReason = "Target path cannot be verified: it does not name a single local path as given"

// LocalTargetPaths returns the local paths the sensitive and boundary checks must cover for a
// tool target. A plain target is returned as is: the tool opens the name exactly as given, so
// it is never trimmed or rewritten. A file:// URI yields its percent-decoded path and, when the
// escaped spelling differs, that spelling too, since a consumer that does not decode opens the
// literal name. Other URLs are returned unchanged.
//
// ok is false when the target cannot be tied to the path the tool opens: leading or trailing
// whitespace (Unicode included, on any target, since " file:///x" is a relative name), a
// network URL with unescaped whitespace, a
// "file:" URI without "//", or a file URI that does not parse, names a host other than
// "localhost" (ASCII only), carries user info, a port, a query, a fragment, a NUL or an escaped
// "%" ("%25", which a second decoding reads as another escape), decodes to an empty
// path or one with surrounding whitespace, or names a drive without a separator ("C:x" is
// relative to that drive's working directory). A plain target is rejected likewise when it
// names a drive without a separator or starts with "~" (home expansion is the caller's).
// Callers must not allow or verify such a target locally.
func LocalTargetPaths(target string) ([]string, bool) {
	if target != strings.TrimSpace(target) {
		return nil, false
	}
	if isURL(target) {
		if strings.IndexFunc(target, unicode.IsSpace) == -1 {
			return []string{target}, true
		}
		return nil, false
	}
	if !isFileURI(target) {
		// "file:/x" is a file URI to RFC 8089 parsers but a relative name to the resolver.
		if strings.HasPrefix(strings.ToLower(target), "file:") {
			return nil, false
		}
		// "C:x" is relative to that drive's working directory, and "~name" to another user's
		// home: neither is the name the resolver would check.
		if isDriveRelative(target) || strings.HasPrefix(target, "~") {
			return nil, false
		}
		return []string{target}, true
	}
	decoded, literal, ok := parseFileURI(target)
	if !ok {
		return nil, false
	}
	if literal != decoded {
		return []string{decoded, literal}, true
	}
	return []string{decoded}, true
}

// TargetPaths returns the local paths to check for one of call's targets, as LocalTargetPaths
// does, with stricter rules for an MCP call. Its server reads a target however it chooses, so
// the target is verifiable only as a plain single-line path whose meaning does not depend on
// the server: no control characters, no URL (a web or custom URI kept as a target may also
// name a local path), and no UNC, device or NT namespace prefix.
func TargetPaths(call *harness.NormalizedToolCall, target string) ([]string, bool) {
	paths, ok := LocalTargetPaths(target)
	if ok && call != nil && call.MCP != nil {
		if !mcpTargetVerifiable(target) {
			return nil, false
		}
		for _, path := range paths {
			if !mcpTargetVerifiable(path) {
				return nil, false
			}
		}
	}
	return paths, ok
}

func mcpTargetVerifiable(target string) bool {
	if strings.ContainsFunc(target, unicode.IsControl) || isURL(target) || strings.HasPrefix(target, `\`) {
		return false
	}
	slashed := normalizePathSeparators(target)
	return !strings.HasPrefix(slashed, "//") && !strings.HasPrefix(slashed, "/??/")
}

// isDriveRelative reports whether p names a Windows drive without a separator after it.
func isDriveRelative(p string) bool {
	return len(p) >= 2 && isDriveLetter(p[0]) && p[1] == ':' && (len(p) == 2 || p[2] != '/' && p[2] != '\\')
}

// parseFileURI parses a file:// URI into its percent-decoded path and its escaped spelling.
// A Windows drive path ("file:///C:/x") loses the slash before the drive letter.
func parseFileURI(raw string) (decoded, literal string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "file") || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", "", false
	}
	if host := u.Host; host != "" && !isASCIILocalhost(host) {
		// A remote host, a port, a drive letter in the host position, or a name that only
		// folds to "localhost" outside ASCII.
		return "", "", false
	}
	if strings.Contains(strings.ToLower(u.EscapedPath()), "%25") {
		// An escaped "%": a consumer that decodes again opens another name.
		return "", "", false
	}
	decoded, okDecoded := dropDriveSlash(u.Path)
	literal, okLiteral := dropDriveSlash(u.EscapedPath())
	if !okDecoded || !okLiteral || decoded == "" || decoded != strings.TrimSpace(decoded) ||
		strings.ContainsRune(decoded, 0) || strings.ContainsRune(literal, 0) {
		return "", "", false
	}
	return decoded, literal, true
}

// isASCIILocalhost reports whether host is "localhost" in any ASCII letter case.
func isASCIILocalhost(host string) bool {
	const want = "localhost"
	if len(host) != len(want) {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != want[i] {
			return false
		}
	}
	return true
}

// dropDriveSlash turns "/C:/x" into "C:/x". ok is false for a drive with no separator after it
// ("/C:" or "/C:x"), which names a drive-relative path, not an absolute one.
func dropDriveSlash(p string) (string, bool) {
	if len(p) >= 3 && p[0] == '/' && isDriveLetter(p[1]) && p[2] == ':' {
		if len(p) == 3 || (p[3] != '/' && p[3] != '\\') {
			return "", false
		}
		return p[1:], true
	}
	return p, true
}

// hasUnverifiableTarget reports whether the call names a target that LocalTargetPaths rejects.
func hasUnverifiableTarget(call *harness.NormalizedToolCall) bool {
	if call == nil {
		return false
	}
	for _, target := range call.Targets() {
		if _, ok := TargetPaths(call, target); !ok {
			return true
		}
	}
	return false
}
