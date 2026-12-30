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
		description: "Claude Code Stop hook ingesting turns into staging.db",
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
	tmpFile, err := os.CreateTemp(dir, ".hook-*")
	if err != nil {
		return nil, fmt.Errorf("create temp hook script in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	if cerr := tmpFile.Chmod(0o755); cerr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("chmod hook script %q: %w", tmpPath, cerr)
	}
	if _, werr := tmpFile.Write([]byte(info.ScriptContent)); werr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("write hook script %q: %w", tmpPath, werr)
	}
	if cerr := tmpFile.Close(); cerr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close hook script %q: %w", tmpPath, cerr)
	}
	if rerr := os.Rename(tmpPath, scriptPath); rerr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("rename hook script %q: %w", scriptPath, rerr)
	}

	snippetPath := filepath.Join(dir, info.SnippetName)
	if f, err := os.OpenFile(snippetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err == nil {
		_, werr := f.Write([]byte(info.SnippetContent))
		cerr := f.Close()
		if werr != nil {
			return nil, fmt.Errorf("write snippet %q: %w", snippetPath, werr)
		}
		if cerr != nil {
			return nil, fmt.Errorf("close snippet %q: %w", snippetPath, cerr)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("create snippet %q: %w", snippetPath, err)
	}

	return &InstallResult{
		Harness:     info.Name,
		Dir:         dir,
		ScriptPath:  scriptPath,
		SnippetPath: snippetPath,
	}, nil
}
