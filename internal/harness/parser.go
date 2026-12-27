package harness

import (
	"encoding/json"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
)

// ParsedMeta captures session/workspace metadata extracted from native harness JSON payloads.
type ParsedMeta struct {
	SessionID string
	Workspace string
}

// ParseHarnessJSONLine parses flat {"content": ...} JSONL and native Claude Code, Gemini CLI,
// and Codex hook/transcript JSON objects into ChunkInput records without external tools.
func ParseHarnessJSONLine(line, defaultRole, defaultTool string, defaultExit *int) ([]store.ChunkInput, ParsedMeta, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") {
		return nil, ParsedMeta{}, false
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return nil, ParsedMeta{}, false
	}

	meta := ParsedMeta{
		SessionID: firstNonEmptyJSONString(raw, "session_id", "sessionId", "thread-id", "thread_id"),
		Workspace: firstNonEmptyJSONString(raw, "cwd", "workspace", "project_dir"),
	}

	// 1. Standard flat cortex JSONL format (explicit "content" string field).
	if cRaw, hasContent := raw["content"]; hasContent {
		var contentStr string
		if err := json.Unmarshal(cRaw, &contentStr); err == nil {
			if strings.TrimSpace(contentStr) == "" {
				return nil, meta, true
			}
			role := firstNonEmptyJSONString(raw, "role")
			if role == "" {
				role = defaultRole
			}
			tool := firstNonEmptyJSONString(raw, "tool_name")
			if tool == "" {
				tool = defaultTool
			}
			turnIdx := 0
			if tRaw, ok := raw["turn_index"]; ok {
				var n int
				if json.Unmarshal(tRaw, &n) == nil {
					turnIdx = n
				}
			}
			ec := defaultExit
			if eRaw, ok := raw["exit_code"]; ok {
				var n int
				if json.Unmarshal(eRaw, &n) == nil {
					ec = &n
				}
			}
			return []store.ChunkInput{{
				TurnIndex: turnIdx,
				Role:      role,
				Content:   contentStr,
				ToolName:  tool,
				ExitCode:  ec,
			}}, meta, true
		}
	}

	// 2. Claude Code transcript format: {"type":"assistant"|"user","message":{"role":...,"content":...}}.
	if msgRaw, hasMsg := raw["message"]; hasMsg {
		var msg struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(msgRaw, &msg); err == nil && len(msg.Content) > 0 {
			text, toolName := extractMessageContent(msg.Content)
			if strings.TrimSpace(text) == "" {
				// Recognized native message record without text (e.g. tool_use-only): skip cleanly instead of ingesting raw JSON.
				return nil, meta, true
			}
			role := normalizeRole(msg.Role, defaultRole)
			if toolName == "" {
				toolName = defaultTool
			}
			return []store.ChunkInput{{
				Role:     role,
				Content:  text,
				ToolName: toolName,
				ExitCode: defaultExit,
			}}, meta, true
		}
	}

	// 3. Claude Code / Codex hook payloads with last_assistant_message / last-assistant-message.
	if msg := firstNonEmptyJSONString(raw, "last_assistant_message", "last-assistant-message"); msg != "" {
		return []store.ChunkInput{{
			Role:     "assistant",
			Content:  msg,
			ToolName: defaultTool,
			ExitCode: defaultExit,
		}}, meta, true
	}

	// 4. Gemini CLI hook payloads with prompt / prompt_response.
	prompt := firstNonEmptyJSONString(raw, "prompt")
	resp := firstNonEmptyJSONString(raw, "prompt_response", "response")
	if prompt != "" || resp != "" {
		var out []store.ChunkInput
		if prompt != "" {
			out = append(out, store.ChunkInput{
				Role:     "user",
				Content:  prompt,
				ToolName: defaultTool,
			})
		}
		if resp != "" {
			out = append(out, store.ChunkInput{
				Role:     "assistant",
				Content:  resp,
				ToolName: defaultTool,
				ExitCode: defaultExit,
			})
		}
		return out, meta, true
	}

	return nil, meta, false
}

func firstNonEmptyJSONString(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if t := strings.TrimSpace(s); t != "" {
				return t
			}
		}
	}
	return ""
}

func extractMessageContent(raw json.RawMessage) (text string, toolName string) {
	return extractMessageContentDepth(raw, 0)
}

func extractMessageContentDepth(raw json.RawMessage, depth int) (text string, toolName string) {
	if len(raw) == 0 || depth > 4 {
		return "", ""
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		return strings.TrimSpace(asStr), ""
	}
	var blocks []struct {
		Type    string          `json:"type"`
		Text    string          `json:"text"`
		Name    string          `json:"name"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return "", ""
	}
	var parts []string
	for _, b := range blocks {
		switch b.Type {
		case "text":
			if t := strings.TrimSpace(b.Text); t != "" {
				parts = append(parts, t)
			}
		case "tool_use":
			if toolName == "" && b.Name != "" {
				toolName = b.Name
			}
		case "tool_result":
			if nestedText, nestedTool := extractMessageContentDepth(b.Content, depth+1); nestedText != "" {
				parts = append(parts, nestedText)
				if toolName == "" && nestedTool != "" {
					toolName = nestedTool
				}
			}
		}
	}
	return strings.Join(parts, "\n"), toolName
}

func normalizeRole(role, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "user", "assistant", "tool":
		return strings.ToLower(strings.TrimSpace(role))
	default:
		if fallback != "" {
			return fallback
		}
		return "assistant"
	}
}
