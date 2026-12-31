package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// WorkerClient sends deduplicated staging chunks to an LLM worker and returns structured consolidation items.
type WorkerClient interface {
	Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error)
}

type DigestChunk struct {
	ChunkID   string `json:"chunk_id"`
	SessionID string `json:"session_id"`
	Harness   string `json:"harness"`
	Workspace string `json:"workspace,omitempty"`
	TurnIndex int    `json:"turn_index"`
	Role      string `json:"role"`
	ToolName  string `json:"tool_name,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	Content   string `json:"content"`
}

type RecoveryHint struct {
	SessionID         string `json:"session_id"`
	ErrorChunkID      string `json:"error_chunk_id"`
	ErrorTurnIndex    int    `json:"error_turn_index"`
	ErrorExitCode     int    `json:"error_exit_code"`
	ErrorSnippet      string `json:"error_snippet"`
	RecoveryChunkID   string `json:"recovery_chunk_id"`
	RecoveryTurnIndex int    `json:"recovery_turn_index"`
	RecoverySnippet   string `json:"recovery_snippet"`
}

type DigestRequest struct {
	Chunks           []DigestChunk  `json:"chunks"`
	RecoveryHints    []RecoveryHint `json:"recovery_hints,omitempty"`
	ExistingEntities []string       `json:"existing_entities,omitempty"`
	ExistingRules    []string       `json:"existing_rules,omitempty"`
	SelfImprove      bool           `json:"self_improve"`
}

type EntityCandidate struct {
	CanonicalName string            `json:"canonical_name"`
	Type          string            `json:"type"`
	Summary       string            `json:"summary"`
	Attributes    map[string]string `json:"attributes,omitempty"`
	Aliases       []string          `json:"aliases,omitempty"`
	Confidence    float64           `json:"confidence"`
}

type RuleCandidate struct {
	Category   string  `json:"category"`
	Title      string  `json:"title"`
	Content    string  `json:"content"`
	Scope      string  `json:"scope"`
	Confidence float64 `json:"confidence"`
}

type LessonCandidate struct {
	Title      string  `json:"title"`
	Content    string  `json:"content"`
	Scope      string  `json:"scope"`
	Confidence float64 `json:"confidence"`
}

type Refinement struct {
	TargetType     string  `json:"target_type"`
	TargetNameOrID string  `json:"target_name_or_id"`
	UpdatedSummary string  `json:"updated_summary"`
	Confidence     float64 `json:"confidence"`
}

type DigestResponse struct {
	EntitiesUpsert []EntityCandidate `json:"entities_upsert"`
	RulesUpsert    []RuleCandidate   `json:"rules_upsert"`
	LessonsLearned []LessonCandidate `json:"lessons_learned"`
	Refinements    []Refinement      `json:"refinements"`
}

const consolidationSystemPrompt = `You are a memory consolidation worker for agent-cortex.
Analyze the provided session chunks and error-to-recovery hints. Return ONLY a strict JSON object with keys:
{
  "entities_upsert": [{"canonical_name": "...", "type": "...", "summary": "...", "attributes": {"k":"v"}, "aliases": ["..."], "confidence": 0.9}],
  "rules_upsert": [{"category": "preference|constraint|playbook|general", "title": "...", "content": "...", "scope": "global", "confidence": 0.9}],
  "lessons_learned": [{"title": "...", "content": "...", "scope": "global", "confidence": 0.9}],
  "refinements": [{"target_type": "entity|rule", "target_name_or_id": "...", "updated_summary": "...", "confidence": 0.9}]
}
Do not invent secrets or include raw credentials.`

// NewWorkerClient constructs the HTTP WorkerClient configured by PipelineConfig.
func NewWorkerClient(cfg config.PipelineConfig) (WorkerClient, error) {
	apiKey := ""
	if envName := strings.TrimSpace(cfg.WorkerAPIKeyEnv); envName != "" {
		apiKey = strings.TrimSpace(os.Getenv(envName))
	}
	httpClient := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	switch cfg.WorkerProvider {
	case "gemini":
		baseURL := strings.TrimRight(strings.TrimSpace(cfg.WorkerBaseURL), "/")
		if baseURL == "" {
			if apiKey == "" {
				return nil, fmt.Errorf("missing gemini API key in env %s", cfg.WorkerAPIKeyEnv)
			}
			baseURL = "https://generativelanguage.googleapis.com"
		} else if err := validateWorkerBaseURL(baseURL, true); err != nil {
			return nil, err
		}
		return &GeminiClient{BaseURL: baseURL, Model: cfg.WorkerModel, APIKey: apiKey, HTTP: httpClient}, nil
	case "openai":
		baseURL := strings.TrimRight(strings.TrimSpace(cfg.WorkerBaseURL), "/")
		if baseURL == "" {
			if apiKey == "" {
				return nil, fmt.Errorf("missing openai API key in env %s", cfg.WorkerAPIKeyEnv)
			}
			baseURL = "https://api.openai.com"
		} else if err := validateWorkerBaseURL(baseURL, true); err != nil {
			return nil, err
		}
		return &OpenAIClient{BaseURL: baseURL, Model: cfg.WorkerModel, APIKey: apiKey, HTTP: httpClient}, nil
	case "ollama":
		baseURL := strings.TrimRight(strings.TrimSpace(cfg.WorkerBaseURL), "/")
		if baseURL == "" {
			baseURL = "http://localhost:11434"
		} else if err := validateWorkerBaseURL(baseURL, false); err != nil {
			return nil, err
		}
		return &OllamaClient{BaseURL: baseURL, Model: cfg.WorkerModel, APIKey: apiKey, HTTP: httpClient}, nil
	case "harness":
		return &HarnessWorkerClient{
			Harness:   cfg.WorkerHarness,
			Binary:    cfg.WorkerHarnessBin,
			Model:     cfg.WorkerModel,
			ExtraArgs: cfg.WorkerHarnessArgs,
			Timeout:   defaultHarnessWorkerTimeout,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported worker_provider %q", cfg.WorkerProvider)
	}
}

func validateWorkerBaseURL(raw string, requireTLSNonLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid worker_base_url %q", raw)
	}
	if u.User != nil {
		return errors.New("worker_base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("worker_base_url must not contain query or fragment")
	}
	if requireTLSNonLoopback && u.Scheme == "http" && !isLoopbackWorkerHost(u.Hostname()) {
		return fmt.Errorf("refusing cleartext HTTP worker_base_url %q (use https:// for non-loopback endpoints)", raw)
	}
	return nil
}

func isLoopbackWorkerHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type GeminiClient struct {
	BaseURL string
	Model   string
	APIKey  string
	HTTP    *http.Client
}

func (c *GeminiClient) Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	bodyObj := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]any{{"text": consolidationSystemPrompt}},
		},
		"contents": []map[string]any{
			{"parts": []map[string]any{{"text": string(reqBytes)}}},
		},
		"generationConfig": map[string]any{
			"responseMimeType": "application/json",
		},
	}
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1beta/models/" + url.PathEscape(c.Model) + ":generateContent"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("x-goog-api-key", c.APIKey)
	}

	respBytes, err := doHTTP(c.HTTP, httpReq)
	if err != nil {
		return nil, fmt.Errorf("gemini consolidate: %w", err)
	}

	var raw struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("decode gemini envelope: %w", err)
	}
	if len(raw.Candidates) == 0 || len(raw.Candidates[0].Content.Parts) == 0 {
		return nil, errors.New("gemini returned no candidate parts")
	}
	var combined strings.Builder
	for _, part := range raw.Candidates[0].Content.Parts {
		combined.WriteString(part.Text)
	}
	return decodeDigestResponse(combined.String())
}

type OpenAIClient struct {
	BaseURL string
	Model   string
	APIKey  string
	HTTP    *http.Client
}

func (c *OpenAIClient) Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	bodyObj := map[string]any{
		"model": c.Model,
		"messages": []map[string]string{
			{"role": "system", "content": consolidationSystemPrompt},
			{"role": "user", "content": string(reqBytes)},
		},
		"response_format": map[string]string{"type": "json_object"},
	}
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}

	respBytes, err := doHTTP(c.HTTP, httpReq)
	if err != nil {
		return nil, fmt.Errorf("openai consolidate: %w", err)
	}

	var raw struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("decode openai envelope: %w", err)
	}
	if len(raw.Choices) == 0 {
		return nil, errors.New("openai returned no choices")
	}
	return decodeDigestResponse(raw.Choices[0].Message.Content)
}

type OllamaClient struct {
	BaseURL string
	Model   string
	APIKey  string
	HTTP    *http.Client
}

func (c *OllamaClient) Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	bodyObj := map[string]any{
		"model": c.Model,
		"messages": []map[string]string{
			{"role": "system", "content": consolidationSystemPrompt},
			{"role": "user", "content": string(reqBytes)},
		},
		"format": "json",
		"stream": false,
	}
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/api/chat"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}

	respBytes, err := doHTTP(c.HTTP, httpReq)
	if err != nil {
		return nil, fmt.Errorf("ollama consolidate: %w", err)
	}

	var raw struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(respBytes, &raw); err != nil {
		return nil, fmt.Errorf("decode ollama envelope: %w", err)
	}
	if strings.TrimSpace(raw.Message.Content) == "" {
		return nil, errors.New("ollama returned empty message content")
	}
	return decodeDigestResponse(raw.Message.Content)
}

func doHTTP(client *http.Client, req *http.Request) ([]byte, error) {
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := store.StripANSI(strings.TrimSpace(string(data)))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "..."
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)
	}
	return data, nil
}

// StripCodeFences removes surrounding markdown code fences if a provider wrapped JSON in them.
func StripCodeFences(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.IndexByte(s, '\n'); idx >= 0 {
			s = s[idx+1:]
		} else {
			s = strings.TrimPrefix(s, "```json")
			s = strings.TrimPrefix(s, "```")
		}
		s = strings.TrimSpace(s)
		s = strings.TrimSuffix(s, "```")
		s = strings.TrimSpace(s)
	}
	return s
}

func decodeDigestResponse(raw string) (*DigestResponse, error) {
	cleaned := StripCodeFences(raw)

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cleaned), &top); err != nil {
		return nil, fmt.Errorf("parse worker JSON response: %w", err)
	}
	hasKnown := false
	for _, k := range []string{"entities_upsert", "rules_upsert", "lessons_learned", "refinements"} {
		if _, ok := top[k]; ok {
			hasKnown = true
			break
		}
	}
	if !hasKnown {
		return nil, errors.New("parse worker JSON response: missing expected consolidation keys")
	}

	var out DigestResponse
	dec := json.NewDecoder(strings.NewReader(cleaned))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("parse worker JSON response: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("parse worker JSON response: unexpected trailing JSON data")
	}
	return &out, nil
}
