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
// selected protocol. When acceptPost is true it can dispatch PostToolUse before
// any tool arguments are decoded.
func ParseHookPayload(raw []byte, acceptPost bool) (*NormalizedToolCall, bool, error) {
	return parseHookPayload(raw, acceptPost, HarnessUnknown)
}

// ParseGatePayload uses the gate's explicit protocol when normalizing calls that
// share an envelope. Auto-detecting gates also accept the PostToolUse envelope.
func ParseGatePayload(raw []byte, expected HarnessType) (*NormalizedToolCall, bool, error) {
	return parseHookPayload(raw, expected == HarnessUnknown, expected)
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
	if acceptPost {
		if call := payload.postToolUse(); call != nil {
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

const hookEventPostToolUse = "PostToolUse"

// postToolUse returns the lightweight post-tool event, if present. Its fields
// are independent: malformed arguments or output do not change its protocol.
func (p *hookPayload) postToolUse() *NormalizedToolCall {
	field := func(name string) string {
		var value string
		if raw := p.field(name); raw != nil {
			_ = json.Unmarshal(raw, &value)
		}
		return value
	}
	if field("hook_event_name") != hookEventPostToolUse {
		return nil
	}
	return &NormalizedToolCall{
		Harness:   HarnessClaudeCode,
		HookEvent: hookEventPostToolUse,
		ToolName:  field("tool_name"),
		SessionID: field("session_id"),
		Cwd:       field("cwd"),
	}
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
