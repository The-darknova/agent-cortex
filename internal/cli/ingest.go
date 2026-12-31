package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/harness"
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
		fileFlag            string
		dedupeFlag          bool
		allowDuplicatesFlag bool
	)

	cmd := &cobra.Command{
		Use:   "ingest",
		Short: "Ingest conversation turns or command outputs into staging.db",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if os.Getenv("CORTEX_DIGEST_SUBPROCESS") == "1" {
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{
						"ingested": 0,
						"skipped":  "digest_subprocess",
					})
				}
				_, err := fmt.Fprintln(app.Stdout, "ingested=0 skipped=digest_subprocess")
				return WrapExitError(1, err)
			}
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

			const maxIngestBytes = 32 * 1024 * 1024
			var raw []byte
			var err error
			if useStdin {
				raw, err = io.ReadAll(io.LimitReader(app.Stdin, maxIngestBytes+1))
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read stdin: %w", err))
				}
				if len(raw) > maxIngestBytes {
					return NewExitError(2, "ingest stdin exceeds 32 MiB limit")
				}
			} else {
				f, oerr := os.Open(fileFlag)
				if oerr != nil {
					return WrapExitError(1, fmt.Errorf("open %q: %w", fileFlag, oerr))
				}
				info, serr := f.Stat()
				if serr != nil {
					_ = f.Close()
					return WrapExitError(1, fmt.Errorf("stat %q: %w", fileFlag, serr))
				}
				if !info.Mode().IsRegular() {
					_ = f.Close()
					return NewExitError(2, fmt.Sprintf("%q is not a regular file", fileFlag))
				}
				raw, err = io.ReadAll(io.LimitReader(f, maxIngestBytes+1))
				_ = f.Close()
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read %q: %w", fileFlag, err))
				}
				if len(raw) > maxIngestBytes {
					return NewExitError(2, fmt.Sprintf("%q exceeds 32 MiB limit", fileFlag))
				}
			}

			inputs, meta, err := parseIngestInputs(raw, useStdin, roleFlag, toolFlag, exitCodePtr)
			if err != nil {
				return WrapExitError(2, err)
			}
			if len(inputs) == 0 {
				return NewExitError(2, "no ingestable content provided")
			}

			effectiveSession := sessionFlag
			if meta.SessionID != "" && isDefaultHookSession(effectiveSession) {
				effectiveSession = meta.SessionID
			}
			effectiveWorkspace := workspaceFlag
			if effectiveWorkspace == "" && meta.Workspace != "" {
				effectiveWorkspace = meta.Workspace
			}

			if cmd.Flags().Changed("dedupe") && dedupeFlag && allowDuplicatesFlag {
				return NewExitError(2, "--dedupe and --allow-duplicates are mutually exclusive")
			}
			dedupe := !allowDuplicatesFlag
			if cmd.Flags().Changed("dedupe") && !dedupeFlag {
				dedupe = false
			}

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			chunks, err := ss.IngestChunksWithOptions(cmd.Context(), effectiveSession, harnessFlag, effectiveWorkspace, inputs, dedupe)
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				ids := make([]string, 0, len(chunks))
				for _, c := range chunks {
					ids = append(ids, c.ID)
				}
				return WriteJSON(app.Stdout, map[string]any{
					"session_id": strings.TrimSpace(effectiveSession),
					"harness":    strings.TrimSpace(harnessFlag),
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
			_, err = fmt.Fprintf(app.Stdout, "ingested=%d session=%s first_id=%s last_id=%s\n", len(chunks), strings.TrimSpace(effectiveSession), firstID, lastID)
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
	cmd.Flags().BoolVar(&dedupeFlag, "dedupe", true, "Skip chunks whose (session_id, content_hash) already exists (default true)")
	cmd.Flags().BoolVar(&allowDuplicatesFlag, "allow-duplicates", false, "Append chunks even if (session_id, content_hash) already exists")
	return cmd
}

func isDefaultHookSession(s string) bool {
	switch strings.TrimSpace(s) {
	case "claude-default", "gemini-default", "codex-default", "shell-default":
		return true
	default:
		return false
	}
}

func parseIngestInputs(raw []byte, isStdin bool, defaultRole, defaultTool string, defaultExit *int) ([]store.ChunkInput, harness.ParsedMeta, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, harness.ParsedMeta{}, nil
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
		return nil, harness.ParsedMeta{}, fmt.Errorf("scan input: %w", err)
	}
	if len(lines) == 0 {
		return nil, harness.ParsedMeta{}, nil
	}

	// Single-object native hook payload on stdin (Claude Code, Gemini CLI, Codex).
	if isStdin && len(lines) == 1 {
		if parsed, meta, ok := harness.ParseHarnessJSONLine(lines[0], defaultRole, defaultTool, defaultExit); ok {
			return parsed, meta, nil
		}
	}

	// If --stdin is plain text or an unrecognized JSON payload (no line parses as a structured turn),
	// ingest the whole stdin payload as a single chunk using the CLI flags.
	if isStdin {
		hasStructured := false
		for _, ln := range lines {
			if isStructuredTurnLine(ln, defaultRole, defaultTool, defaultExit) {
				hasStructured = true
				break
			}
		}
		if !hasStructured {
			return []store.ChunkInput{{
				Role:     defaultRole,
				Content:  string(trimmed),
				ToolName: defaultTool,
				ExitCode: defaultExit,
			}}, harness.ParsedMeta{}, nil
		}
	}

	var firstMeta harness.ParsedMeta
	inputs := make([]store.ChunkInput, 0, len(lines))
	for i, line := range lines {
		if parsed, meta, ok := harness.ParseHarnessJSONLine(line, defaultRole, defaultTool, defaultExit); ok {
			if firstMeta.SessionID == "" && meta.SessionID != "" {
				firstMeta.SessionID = meta.SessionID
			}
			if firstMeta.Workspace == "" && meta.Workspace != "" {
				firstMeta.Workspace = meta.Workspace
			}
			inputs = append(inputs, parsed...)
			continue
		}

		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return nil, firstMeta, fmt.Errorf("invalid JSONL at line %d: %w", i+1, err)
		}

		// A JSON object line lacking a recognized payload field is treated as raw plain-text content.
		inputs = append(inputs, store.ChunkInput{
			Role:     defaultRole,
			Content:  line,
			ToolName: defaultTool,
			ExitCode: defaultExit,
		})
	}
	return inputs, firstMeta, nil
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

func isStructuredTurnLine(line, defaultRole, defaultTool string, defaultExit *int) bool {
	if !strings.HasPrefix(line, "{") {
		return false
	}
	_, _, ok := harness.ParseHarnessJSONLine(line, defaultRole, defaultTool, defaultExit)
	return ok
}
