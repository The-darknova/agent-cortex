package cli

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
)

func newIndexCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "index",
		Short: "Show compact memory manifest (<200 tokens)",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			stats, err := cs.IndexStats(cmd.Context(), ss, vaultPath)
			if err != nil {
				return WrapExitError(1, err)
			}
			if stats.VaultExists {
				// Non-interactive check only: never prompt /dev/tty during `cortex index`.
				if v, verr := vault.Open(vaultPath, cs.DeviceID(), vault.PassphraseOptions{
					UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
					AllowInteractive: false,
					Keyring:          app.keyring(),
				}); verr == nil {
					cnt := len(v.List(""))
					stats.VaultEntries = &cnt
					v.Close()
				}
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, stats)
			}

			out := formatCompactIndex(stats)
			_, err = fmt.Fprint(app.Stdout, out)
			return err
		},
	}
}

func formatCompactIndex(s *store.IndexStats) string {
	vaultState := "absent"
	if s.VaultExists {
		if s.VaultEntries != nil {
			vaultState = fmt.Sprintf("present(%d)", *s.VaultEntries)
		} else {
			vaultState = "present"
		}
	}
	digestAt := s.LastDigestAt
	if digestAt == "" {
		digestAt = "none"
	}
	pullAt := s.LastPullAt
	if pullAt == "" {
		pullAt = "none"
	}

	header := fmt.Sprintf(
		"entities=%d rules=%d pending=%d staging=%d/%d vault=%s",
		s.EntitiesActive, s.RulesActive, s.PendingReview, s.StagingUnprocessed, s.StagingTotal, vaultState,
	)

	const maxIndexTypes = 8
	var typeParts []string
	if len(s.EntityTypes) > 0 {
		keys := make([]string, 0, len(s.EntityTypes))
		for k := range s.EntityTypes {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if s.EntityTypes[keys[i]] != s.EntityTypes[keys[j]] {
				return s.EntityTypes[keys[i]] > s.EntityTypes[keys[j]]
			}
			return keys[i] < keys[j]
		})
		limit := len(keys)
		if limit > maxIndexTypes {
			limit = maxIndexTypes
		}
		for _, k := range keys[:limit] {
			typeParts = append(typeParts, fmt.Sprintf("%s:%d", k, s.EntityTypes[k]))
		}
		if len(keys) > maxIndexTypes {
			typeParts = append(typeParts, fmt.Sprintf("+%d more", len(keys)-maxIndexTypes))
		}
	}

	rulesCopy := append([]string(nil), s.TopRules...)
	for i := range rulesCopy {
		rulesCopy[i] = truncateWordsOrChars(rulesCopy[i], 36)
	}

	build := func(tParts, rParts []string, includeSync bool) string {
		var lines []string
		lines = append(lines, header)
		if len(tParts) > 0 {
			lines = append(lines, "types="+strings.Join(tParts, ","))
		}
		if len(rParts) > 0 {
			lines = append(lines, "top_rules="+strings.Join(rParts, " | "))
		}
		if includeSync {
			lines = append(lines, fmt.Sprintf("digest=%s pull=%s", digestAt, pullAt))
		}
		return strings.Join(lines, "\n") + "\n"
	}

	out := build(typeParts, rulesCopy, true)
	// Hard-cap strictly below 200 tokens (target <= 160).
	for EstimateTokens(out) >= 180 && len(rulesCopy) > 0 {
		rulesCopy = rulesCopy[:len(rulesCopy)-1]
		out = build(typeParts, rulesCopy, true)
	}
	for EstimateTokens(out) >= 180 && len(typeParts) > 0 {
		typeParts = typeParts[:len(typeParts)-1]
		out = build(typeParts, rulesCopy, true)
	}
	if EstimateTokens(out) >= 180 {
		out = build(nil, nil, false)
	}
	return out
}

func truncateWordsOrChars(s string, maxChars int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars-3]) + "..."
}
