package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

type ingestJSONLine struct {
	TurnIndex *int    `json:"turn_index"`
	Role      string  `json:"role"`
	Content   *string `json:"content"`
	ToolName  string  `json:"tool_name"`
	ExitCode  *int    `json:"exit_code"`
}

func newIngestCmd(app *App) *cobra.Command {
	var (
		harnessFlag   string
		sessionFlag   string
		workspaceFlag string
		roleFlag      string
		toolFlag      string
		exitCodeFlag  int
		stdinFlag     bool
		fileFlag      string
		dedupeFlag    bool
	)

	cmd := &cobra.Command{
		Use:   "ingest",
		Short: "Ingest conversation turns or command outputs into staging.db",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(harnessFlag) == "" {
				return NewExitError(2, "--harness is required")
			}
			if strings.TrimSpace(sessionFlag) == "" {
				return NewExitError(2, "--session is required")
			}
			hasFile := strings.TrimSpace(fileFlag) != ""
			if stdinFlag && hasFile {
				return NewExitError(2, "exactly one of --stdin or --file must be specified")
			}
			useStdin := stdinFlag
			if !stdinFlag && !hasFile {
				if isPipedStdin(app.Stdin) {
					useStdin = true
				} else {
					return NewExitError(2, "exactly one of --stdin or --file must be specified")
				}
			}
			switch roleFlag {
			case "user", "assistant", "tool":
			default:
				return NewExitError(2, fmt.Sprintf("invalid --role %q (expected user|assistant|tool)", roleFlag))
			}

			var exitCodePtr *int
			if cmd.Flags().Changed("exit-code") {
				v := exitCodeFlag
				exitCodePtr = &v
			}

			var raw []byte
			var err error
			if useStdin {
				raw, err = io.ReadAll(app.Stdin)
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read stdin: %w", err))
				}
			} else {
				raw, err = os.ReadFile(fileFlag)
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read %q: %w", fileFlag, err))
				}
			}

			inputs, err := parseIngestInputs(raw, useStdin, roleFlag, toolFlag, exitCodePtr)
			if err != nil {
				return WrapExitError(2, err)
			}
			if len(inputs) == 0 {
				return NewExitError(2, "no ingestable content provided")
			}

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			chunks, err := ss.IngestChunksWithOptions(cmd.Context(), sessionFlag, harnessFlag, workspaceFlag, inputs, dedupeFlag)
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				ids := make([]string, 0, len(chunks))
				for _, c := range chunks {
					ids = append(ids, c.ID)
				}
				return WriteJSON(app.Stdout, map[string]any{
					"session_id": sessionFlag,
					"harness":    harnessFlag,
					"ingested":   len(chunks),
					"chunk_ids":  ids,
				})
			}

			firstID := ""
			lastID := ""
			if len(chunks) > 0 {
				firstID = chunks[0].ID
				lastID = chunks[len(chunks)-1].ID
			}
			_, err = fmt.Fprintf(app.Stdout, "ingested=%d session=%s first_id=%s last_id=%s\n", len(chunks), sessionFlag, firstID, lastID)
			return err
		},
	}

	cmd.Flags().StringVar(&harnessFlag, "harness", "", "Harness name (e.g. claude-code, gemini-cli)")
	cmd.Flags().StringVar(&sessionFlag, "session", "", "Session identifier")
	cmd.Flags().StringVar(&workspaceFlag, "workspace", "", "Workspace path")
	cmd.Flags().StringVar(&roleFlag, "role", "user", "Default role (user|assistant|tool)")
	cmd.Flags().StringVar(&toolFlag, "tool", "", "Default tool name")
	cmd.Flags().IntVar(&exitCodeFlag, "exit-code", 0, "Command exit code (omit for NULL)")
	cmd.Flags().BoolVar(&stdinFlag, "stdin", false, "Read JSONL or plain text from stdin")
	cmd.Flags().StringVar(&fileFlag, "file", "", "Read JSONL from file path")
	cmd.Flags().BoolVar(&dedupeFlag, "dedupe", false, "Skip chunks whose (session_id, content_hash) already exists")
	return cmd
}

func parseIngestInputs(raw []byte, isStdin bool, defaultRole, defaultTool string, defaultExit *int) ([]store.ChunkInput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	var lines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan input: %w", err)
	}
	if len(lines) == 0 {
		return nil, nil
	}

	// If --stdin is plain text or a raw JSON payload without a structured "content" field,
	// ingest the whole stdin payload as a single chunk using the CLI flags.
	if isStdin && !isStructuredTurnLine(lines[0]) {
		return []store.ChunkInput{{
			Role:     defaultRole,
			Content:  string(trimmed),
			ToolName: defaultTool,
			ExitCode: defaultExit,
		}}, nil
	}

	inputs := make([]store.ChunkInput, 0, len(lines))
	for i, line := range lines {
		var obj ingestJSONLine
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			if isStdin && i == 0 {
				return []store.ChunkInput{{
					Role:     defaultRole,
					Content:  string(trimmed),
					ToolName: defaultTool,
					ExitCode: defaultExit,
				}}, nil
			}
			return nil, fmt.Errorf("invalid JSONL at line %d: %w", i+1, err)
		}

		// A JSON object line lacking an explicit "content" field is treated as raw plain-text content.
		if obj.Content == nil {
			if isStdin && i == 0 {
				return []store.ChunkInput{{
					Role:     defaultRole,
					Content:  string(trimmed),
					ToolName: defaultTool,
					ExitCode: defaultExit,
				}}, nil
			}
			inputs = append(inputs, store.ChunkInput{
				Role:     defaultRole,
				Content:  line,
				ToolName: defaultTool,
				ExitCode: defaultExit,
			})
			continue
		}

		turnIdx := 0
		if obj.TurnIndex != nil {
			turnIdx = *obj.TurnIndex
		}
		role := strings.TrimSpace(obj.Role)
		if role == "" {
			role = defaultRole
		}
		tool := strings.TrimSpace(obj.ToolName)
		if tool == "" {
			tool = defaultTool
		}
		ec := obj.ExitCode
		if ec == nil {
			ec = defaultExit
		}
		inputs = append(inputs, store.ChunkInput{
			TurnIndex: turnIdx,
			Role:      role,
			Content:   *obj.Content,
			ToolName:  tool,
			ExitCode:  ec,
		})
	}
	return inputs, nil
}

func isPipedStdin(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	mode := info.Mode()
	return mode&os.ModeNamedPipe != 0 || mode.IsRegular()
}

func isStructuredTurnLine(line string) bool {
	if !strings.HasPrefix(line, "{") {
		return false
	}
	var obj ingestJSONLine
	return json.Unmarshal([]byte(line), &obj) == nil && obj.Content != nil
}
