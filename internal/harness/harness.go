package harness

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed templates/*
var templatesFS embed.FS

// Info describes a built-in harness integration adapter and its embedded files.
type Info struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	ScriptName     string `json:"script_name"`
	SnippetName    string `json:"snippet_name"`
	ScriptContent  string `json:"script_content,omitempty"`
	SnippetContent string `json:"snippet_content,omitempty"`
}

// InstallResult describes the files created by InstallHook.
type InstallResult struct {
	Harness     string `json:"harness"`
	Dir         string `json:"dir"`
	ScriptPath  string `json:"script_path"`
	SnippetPath string `json:"snippet_path"`
}

type harnessSpec struct {
	name        string
	description string
	scriptSrc   string
	scriptDst   string
	snippetSrc  string
	snippetDst  string
}

var registry = []harnessSpec{
	{
		name:        "claude-code",
		description: "Claude Code Stop/PostToolUse hook ingesting turns into staging.db",
		scriptSrc:   "templates/claude-code.sh",
		scriptDst:   "cortex-claude-hook.sh",
		snippetSrc:  "templates/claude-code.settings.example.json",
		snippetDst:  "claude-code.settings.example.json",
	},
	{
		name:        "gemini-cli",
		description: "Gemini CLI AfterAgent hook ingesting turns into staging.db",
		scriptSrc:   "templates/gemini-cli.sh",
		scriptDst:   "cortex-gemini-hook.sh",
		snippetSrc:  "templates/gemini-cli.settings.example.json",
		snippetDst:  "gemini-cli.settings.example.json",
	},
	{
		name:        "codex",
		description: "OpenAI Codex CLI notify hook ingesting turns into staging.db",
		scriptSrc:   "templates/codex.sh",
		scriptDst:   "cortex-codex-hook.sh",
		snippetSrc:  "templates/codex.config.example.toml",
		snippetDst:  "codex.config.example.toml",
	},
	{
		name:        "generic",
		description: "Universal shell wrapper and stdin hook for any CLI agent",
		scriptSrc:   "templates/generic.sh",
		scriptDst:   "cortex-generic-hook.sh",
		snippetSrc:  "templates/generic.env.example",
		snippetDst:  "generic.env.example",
	},
}

// ListHarnesses returns metadata for all supported harness templates.
func ListHarnesses() []Info {
	out := make([]Info, 0, len(registry))
	for _, spec := range registry {
		out = append(out, Info{
			Name:        spec.name,
			Description: spec.description,
			ScriptName:  spec.scriptDst,
			SnippetName: spec.snippetDst,
		})
	}
	return out
}

// GetHarness loads the embedded script and snippet for a named harness.
func GetHarness(name string) (*Info, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, spec := range registry {
		if spec.name != key {
			continue
		}
		scriptBytes, err := templatesFS.ReadFile(spec.scriptSrc)
		if err != nil {
			return nil, fmt.Errorf("read embedded script %q: %w", spec.scriptSrc, err)
		}
		snippetBytes, err := templatesFS.ReadFile(spec.snippetSrc)
		if err != nil {
			return nil, fmt.Errorf("read embedded snippet %q: %w", spec.snippetSrc, err)
		}
		return &Info{
			Name:           spec.name,
			Description:    spec.description,
			ScriptName:     spec.scriptDst,
			SnippetName:    spec.snippetDst,
			ScriptContent:  string(scriptBytes),
			SnippetContent: string(snippetBytes),
		}, nil
	}
	return nil, fmt.Errorf("unknown harness %q (available: claude-code, gemini-cli, codex, generic)", name)
}

// PrintHook returns a human-readable script + config snippet bundle for name.
func PrintHook(name string) (string, error) {
	info, err := GetHarness(name)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("# Harness: %s (%s)\n# Script: %s\n%s\n# Config snippet (%s):\n%s",
		info.Name, info.Description, info.ScriptName, info.ScriptContent, info.SnippetName, info.SnippetContent), nil
}

// InstallHook writes the executable hook script (0755) and example snippet (0644, non-destructive)
// into targetDir (defaulting to ~/.config/cortex/hooks/<name>).
func InstallHook(name, targetDir string) (*InstallResult, error) {
	info, err := GetHarness(name)
	if err != nil {
		return nil, err
	}

	dir := strings.TrimSpace(targetDir)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		dir = filepath.Join(home, ".config", "cortex", "hooks", info.Name)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create hook dir %q: %w", dir, err)
	}

	scriptPath := filepath.Join(dir, info.ScriptName)
	if err := os.WriteFile(scriptPath, []byte(info.ScriptContent), 0o755); err != nil {
		return nil, fmt.Errorf("write hook script %q: %w", scriptPath, err)
	}
	if err := os.Chmod(scriptPath, 0o755); err != nil {
		return nil, fmt.Errorf("chmod hook script %q: %w", scriptPath, err)
	}

	snippetPath := filepath.Join(dir, info.SnippetName)
	if _, statErr := os.Stat(snippetPath); errors.Is(statErr, os.ErrNotExist) {
		if err := os.WriteFile(snippetPath, []byte(info.SnippetContent), 0o644); err != nil {
			return nil, fmt.Errorf("write snippet %q: %w", snippetPath, err)
		}
	}

	return &InstallResult{
		Harness:     info.Name,
		Dir:         dir,
		ScriptPath:  scriptPath,
		SnippetPath: snippetPath,
	}, nil
}
