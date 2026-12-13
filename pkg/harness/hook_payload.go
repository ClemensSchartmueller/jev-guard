package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// hookPayload holds the raw fields of a validated hook object in wire order.
// Order matters when a field occurs more than once: PreToolUse has the usual
// encoding/json rules for repeated fields, including merging object values.
type hookPayload struct {
	fields    []hookField
	badNumber []byte
}

type hookField struct {
	name string
	raw  json.RawMessage
}

// ParseHookPayload validates the envelope, then decodes only the fields of the
// selected protocol. When acceptPost is true it can dispatch a post-tool event
// (see postToolUse) before any tool arguments are decoded.
func ParseHookPayload(raw []byte, acceptPost bool) (*NormalizedToolCall, bool, error) {
	return parseHookPayload(raw, acceptPost, HarnessUnknown)
}

// ParseGatePayload uses the gate's explicit protocol when normalizing calls that
// share an envelope. Auto-detecting gates accept the Claude Code and Antigravity
// post-tool envelopes; a Claude Code or Antigravity gate accepts only its own
// harness's, and a Codex gate none.
func ParseGatePayload(raw []byte, expected HarnessType) (*NormalizedToolCall, bool, error) {
	acceptPost := expected != HarnessCodex
	return parseHookPayload(raw, acceptPost, expected)
}

// ParseTruncatedGatePayload reads the top-level fields of an oversized hook.
// It returns a classified post event or, when the event is unreadable, a
// visible Antigravity conversation for conservative taint. Only a classified
// event is eligible for a post-tool reply. A nil call means there is no taint
// to record.
func ParseTruncatedGatePayload(prefix []byte, expected HarnessType) (*NormalizedToolCall, bool) {
	if expected == HarnessCodex {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(prefix, []byte("\xef\xbb\xbf"))))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var payload hookPayload
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			break
		}
		// Record a visible key even if its value extends beyond the cut-off.
		payload.fields = append(payload.fields, hookField{name: name})
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			break
		}
		payload.fields[len(payload.fields)-1].raw = raw
	}
	if payload.hasMixedHookMarkers() {
		return nil, false
	}
	if call := payload.postToolUse(expected, true); call != nil {
		return call, true
	}
	if (expected == HarnessUnknown || expected == HarnessAntigravity) &&
		!payload.hasAnyFold(claudeHookMarkers...) && payload.hasOnlyExact(true, antigravityHookMarkers...) &&
		payload.hasOnlyExact(false, "conversationId") && payload.stringField("hookEventName") == "" {
		if id := payload.stringField("conversationId"); strings.TrimSpace(id) != "" {
			return &NormalizedToolCall{Harness: HarnessAntigravity, SessionID: id}, false
		}
	}
	return nil, false
}

func parseHookPayload(raw []byte, acceptPost bool, expected HarnessType) (*NormalizedToolCall, bool, error) {
	clean := bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(clean)) == 0 {
		return nil, false, ErrEmptyPayload
	}
	var payload hookPayload
	if err := json.Unmarshal(clean, &payload); err != nil {
		return nil, false, fmt.Errorf("failed to unmarshal JSON payload: %w", err)
	}
	if payload.hasMixedHookMarkers() {
		return nil, false, fmt.Errorf("hook payload mixes Claude Code and Antigravity protocol markers")
	}
	if acceptPost {
		if call := payload.postToolUse(expected, false); call != nil {
			return call, true, nil
		}
	}
	call, err := payload.normalize(expected)
	return call, false, err
}

func (p *hookPayload) UnmarshalJSON(data []byte) error {
	*p = hookPayload{}
	if bytes.Equal(data, []byte("null")) {
		return nil
	}
	if data[0] != '{' {
		return fmt.Errorf("expected a JSON object")
	}
	// encoding/json validated the JSON before calling UnmarshalJSON. Keep
	// slices of the original values and leave fields such as the PostToolUse
	// tool response unmaterialized.
	i := 1
	for {
		i = skipJSONSpace(data, i)
		if data[i] == '}' {
			return nil
		}
		end := jsonStringEnd(data, i)
		var name string
		if bytes.IndexByte(data[i:end], '\\') < 0 && utf8.Valid(data[i:end]) {
			name = string(data[i+1 : end-1])
		} else if err := json.Unmarshal(data[i:end], &name); err != nil {
			return err
		}
		start := skipJSONSpace(data, skipJSONSpace(data, end)+1)
		end = p.jsonValueEnd(data, start)
		p.fields = append(p.fields, hookField{name, data[start:end]})
		i = skipJSONSpace(data, end)
		if data[i] == ',' {
			i++
		}
	}
}

// jsonValueEnd skips a value in the already validated object. The legacy
// PreToolUse envelope decoded numbers as float64, including in unused fields,
// so keep its overflow rejection without allocating decoded objects.
func (p *hookPayload) jsonValueEnd(data []byte, i int) int {
	depth := 0
	for {
		switch data[i] {
		case '"':
			i = jsonStringEnd(data, i)
		case '[', '{':
			i++
			depth++
		case ']', '}':
			i++
			depth--
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			start := i
			i++
			for bytes.IndexByte([]byte("0123456789eE+.-"), data[i]) >= 0 {
				i++
			}
			n := data[start:i]
			if p.badNumber == nil && (len(n) >= 309 || bytes.IndexAny(n, "eE") >= 0) {
				if _, err := strconv.ParseFloat(string(n), 64); err != nil {
					p.badNumber = n
				}
			}
		case 't', 'n':
			i += 4
		case 'f':
			i += 5
		default:
			i++
		}
		if depth == 0 {
			return i
		}
	}
}

func skipJSONSpace(data []byte, i int) int {
	for bytes.IndexByte([]byte(" \t\r\n"), data[i]) >= 0 {
		i++
	}
	return i
}

func jsonStringEnd(data []byte, start int) int {
	i := start + 1
	for {
		i += bytes.IndexAny(data[i:], "\\\"")
		if data[i] == '"' {
			return i + 1
		}
		i += 2
	}
}

func (p *hookPayload) field(name string) json.RawMessage {
	for i := len(p.fields) - 1; i >= 0; i-- {
		if p.fields[i].name == name {
			return p.fields[i].raw
		}
	}
	return nil
}

func (p *hookPayload) stringField(name string) string {
	var value string
	if raw := p.field(name); raw != nil {
		_ = json.Unmarshal(raw, &value)
	}
	return value
}

// Post-tool hook events. Claude Code sends PostToolUse after a tool returns and
// PostToolUseFailure after it fails, including an MCP result with isError: true.
// Antigravity sends PostToolUse for both, with the failure text in "error".
const (
	hookEventPostToolUse        = "PostToolUse"
	hookEventPostToolUseFailure = "PostToolUseFailure"
)

// Envelope markers of each harness's hook protocol. A post-tool envelope is
// accepted only when its own markers each appear once, spelled exactly, and no
// marker of the other protocol appears in any letter case.
var (
	claudeHookMarkers      = []string{"hook_event_name", "tool_name", "tool_input"}
	antigravityHookMarkers = []string{"hookEventName", "toolCall"}
)

func (p *hookPayload) hasMixedHookMarkers() bool {
	return p.hasAnyFold(claudeHookMarkers...) && p.hasAnyFold(antigravityHookMarkers...)
}

// postToolUse returns the lightweight post-tool event, if present. Its fields
// are independent: malformed arguments or output do not change its protocol.
// The Claude Code envelope names its event in hook_event_name; the Antigravity
// envelope in hookEventName, next to a toolCall object. expected limits the
// envelopes accepted to that harness's (HarnessUnknown accepts both). For a
// truncated envelope the event marker must be present, but other markers may
// lie beyond the cut-off.
func (p *hookPayload) postToolUse(expected HarnessType, truncated bool) *NormalizedToolCall {
	if (expected == HarnessUnknown || expected == HarnessClaudeCode) &&
		p.hasOnlyExact(truncated, "hook_event_name", "tool_name") {
		if event := p.stringField("hook_event_name"); event == hookEventPostToolUse || event == hookEventPostToolUseFailure {
			return &NormalizedToolCall{
				Harness:   HarnessClaudeCode,
				HookEvent: event,
				ToolName:  p.stringField("tool_name"),
				SessionID: p.stringField("session_id"),
				Cwd:       p.stringField("cwd"),
			}
		}
	}
	if expected != HarnessUnknown && expected != HarnessAntigravity {
		return nil
	}
	if !p.hasOnlyExact(truncated, antigravityHookMarkers...) || p.stringField("hookEventName") != hookEventPostToolUse {
		return nil
	}
	var tool struct {
		Name string `json:"name"`
	}
	if raw := p.field("toolCall"); raw != nil {
		_ = json.Unmarshal(raw, &tool)
	}
	return &NormalizedToolCall{
		Harness:   HarnessAntigravity,
		HookEvent: hookEventPostToolUse,
		ToolName:  tool.Name,
		SessionID: p.stringField("conversationId"),
		Cwd:       p.stringField("cwd"),
	}
}

// hasOnlyExact reports whether each name appears exactly once among the
// fields in any letter case, spelled exactly as given. With missingOK a name
// may also be absent.
func (p *hookPayload) hasOnlyExact(missingOK bool, names ...string) bool {
	for _, name := range names {
		count, exact := 0, false
		for _, f := range p.fields {
			if strings.EqualFold(f.name, name) {
				count++
				exact = exact || f.name == name
			}
		}
		if (count != 1 || !exact) && !(missingOK && count == 0) {
			return false
		}
	}
	return true
}

// hasAnyFold reports whether any field matches one of names in any letter case.
func (p *hookPayload) hasAnyFold(names ...string) bool {
	for _, f := range p.fields {
		for _, name := range names {
			if strings.EqualFold(f.name, name) {
				return true
			}
		}
	}
	return false
}

// normalize decodes only the fields of the detected pre-tool harness.
func (p *hookPayload) normalize(expected HarnessType) (*NormalizedToolCall, error) {
	if p.badNumber != nil {
		return nil, fmt.Errorf("failed to unmarshal JSON payload: number %s is outside the float64 range", p.badNumber)
	}
	if p.field("toolCall") != nil {
		var payload AntigravityPayload
		err := p.decode(
			hookDestination{"toolCall", &payload.ToolCall},
			hookDestination{"workspacePaths", &payload.WorkspacePaths},
			hookDestination{"conversationId", &payload.ConversationID},
			hookDestination{"stepIdx", &payload.StepIdx},
			hookDestination{"invocationNum", &payload.InvocationNum},
			hookDestination{"cwd", &payload.Cwd},
			hookDestination{"transcriptPath", &payload.TranscriptPath},
			hookDestination{"modelName", &payload.ModelName},
		)
		if err != nil {
			return nil, fmt.Errorf("invalid antigravity payload structure: %w", err)
		}
		call := normalizeAntigravityPayload(&payload)
		call.HookEvent = p.stringField("hookEventName")
		call.MCP.setServerProvenance(p.mcpServer())
		return call, nil
	}
	if p.field("tool_name") != nil {
		var payload ClaudePayload
		err := p.decode(
			hookDestination{"tool_name", &payload.ToolName},
			hookDestination{"tool_input", &payload.ToolInput},
			hookDestination{"cwd", &payload.Cwd},
			hookDestination{"session_id", &payload.SessionID},
			hookDestination{"turn_id", &payload.TurnID},
			hookDestination{"hook_event_name", &payload.HookEvent},
		)
		if err != nil {
			return nil, fmt.Errorf("invalid claude/codex payload structure: %w", err)
		}
		return normalizeClaudePayload(&payload, expected, p.mcpServer()), nil
	}
	return nil, ErrUnknownPayload
}

// mcpServer keeps presence distinct from validity. Only the exact wire key
// supplies provenance. Repeated keys and case variants make it unusable.
func (p *hookPayload) mcpServer() *claudeMCPServer {
	const key = "mcp_server"
	var server *claudeMCPServer
	ambiguous := false
	for _, field := range p.fields {
		switch {
		case field.name == key:
			next := decodeMCPServer(field.raw)
			if server == nil {
				server = &next
			} else {
				ambiguous = true
				if server.Name != next.Name {
					server.Name = ""
				}
			}
		case strings.EqualFold(field.name, key):
			ambiguous = true
		}
	}
	if server == nil {
		if ambiguous {
			return &claudeMCPServer{}
		}
		return nil
	}
	if ambiguous {
		server.Source, server.BuiltIn = "", false
	}
	return server
}

func decodeMCPServer(raw json.RawMessage) claudeMCPServer {
	var object hookPayload
	if json.Unmarshal(raw, &object) != nil {
		return claudeMCPServer{}
	}
	var server claudeMCPServer
	seen := make(map[string]bool)
	ambiguous := false
	for _, field := range object.fields {
		if seen[field.name] {
			ambiguous = true
			if field.name == "name" {
				var name string
				_ = json.Unmarshal(field.raw, &name)
				if server.Name != name {
					server.Name = ""
				}
			}
			continue
		}
		seen[field.name] = true
		switch field.name {
		case "name":
			_ = json.Unmarshal(field.raw, &server.Name)
		case "source":
			_ = json.Unmarshal(field.raw, &server.Source)
		case "built_in":
			_ = json.Unmarshal(field.raw, &server.BuiltIn)
		default:
			if strings.EqualFold(field.name, "name") || strings.EqualFold(field.name, "source") || strings.EqualFold(field.name, "built_in") {
				ambiguous = true
			}
		}
	}
	if ambiguous {
		server.Source, server.BuiltIn = "", false
	}
	return server
}

type hookDestination struct {
	name  string
	value interface{}
}

func (p *hookPayload) decode(destinations ...hookDestination) error {
	for _, field := range p.fields {
		for _, dest := range destinations {
			if strings.EqualFold(field.name, dest.name) {
				if err := json.Unmarshal(field.raw, dest.value); err != nil {
					return fmt.Errorf("%s: %w", field.name, err)
				}
				break
			}
		}
	}
	return nil
}
