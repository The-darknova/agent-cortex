package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

var (
	ansiEscapeRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	multiSpaceRe   = regexp.MustCompile(`[ \t]{2,}`)
	multiNewlineRe = regexp.MustCompile(`\n{3,}`)
)

func clampConfidence(c float64) float64 {
	if c < 0 {
		return 0
	}
	if c > 1 {
		return 1
	}
	return c
}

func validateDigestResponse(resp *DigestResponse) error {
	const maxItemsPerBucket = 200
	if resp == nil {
		return nil
	}
	if len(resp.EntitiesUpsert) > maxItemsPerBucket ||
		len(resp.RulesUpsert) > maxItemsPerBucket ||
		len(resp.LessonsLearned) > maxItemsPerBucket ||
		len(resp.Refinements) > maxItemsPerBucket {
		return fmt.Errorf("consolidation response exceeds %d items per bucket", maxItemsPerBucket)
	}
	for i := range resp.EntitiesUpsert {
		resp.EntitiesUpsert[i].Confidence = clampConfidence(resp.EntitiesUpsert[i].Confidence)
		resp.EntitiesUpsert[i].CanonicalName = SanitizeNoise(resp.EntitiesUpsert[i].CanonicalName)
		resp.EntitiesUpsert[i].Summary = SanitizeNoise(resp.EntitiesUpsert[i].Summary)
	}
	for i := range resp.RulesUpsert {
		if store.IsInternalReviewCategory(strings.TrimSpace(resp.RulesUpsert[i].Category)) {
			return fmt.Errorf("refusing internal review category %q in worker rules_upsert", resp.RulesUpsert[i].Category)
		}
		resp.RulesUpsert[i].Confidence = clampConfidence(resp.RulesUpsert[i].Confidence)
		resp.RulesUpsert[i].Title = SanitizeNoise(resp.RulesUpsert[i].Title)
		resp.RulesUpsert[i].Content = SanitizeNoise(resp.RulesUpsert[i].Content)
	}
	for i := range resp.LessonsLearned {
		resp.LessonsLearned[i].Confidence = clampConfidence(resp.LessonsLearned[i].Confidence)
		resp.LessonsLearned[i].Title = SanitizeNoise(resp.LessonsLearned[i].Title)
		resp.LessonsLearned[i].Content = SanitizeNoise(resp.LessonsLearned[i].Content)
	}
	for i := range resp.Refinements {
		resp.Refinements[i].Confidence = clampConfidence(resp.Refinements[i].Confidence)
		resp.Refinements[i].TargetNameOrID = SanitizeNoise(resp.Refinements[i].TargetNameOrID)
		resp.Refinements[i].UpdatedSummary = SanitizeNoise(resp.Refinements[i].UpdatedSummary)
	}
	return nil
}

// AutoSyncFunc optionally triggers remote push after Stage 4 commits locally.
type AutoSyncFunc func(ctx context.Context) error

// DigestOptions configures a single RunDigest execution.
type DigestOptions struct {
	DryRun   bool
	Now      bool
	Worker   WorkerClient
	AutoSync AutoSyncFunc
	Stderr   io.Writer
}

// DigestResult summarizes the outcome of all 4 digest stages.
type DigestResult struct {
	BatchSize         int      `json:"batch_size"`
	UniqueChunks      int      `json:"unique_chunks"`
	Deduplicated      int      `json:"deduplicated"`
	RecoveryHints     int      `json:"recovery_hints"`
	EntitiesMerged    int      `json:"entities_merged"`
	RulesMerged       int      `json:"rules_merged"`
	LessonsMerged     int      `json:"lessons_merged"`
	RefinementsMerged int      `json:"refinements_merged"`
	PendingQueued     int      `json:"pending_queued"`
	PurgedExpired     int      `json:"purged_expired"`
	DryRun            bool     `json:"dry_run"`
	AutoSynced        bool     `json:"auto_synced"`
	AutoSyncWarning   string   `json:"auto_sync_warning,omitempty"`
	Plan              []string `json:"plan,omitempty"`
}

// RunDigest executes the 4-stage consolidation pipeline cleanly and atomically.
func RunDigest(ctx context.Context, cfg *config.Config, cs *store.CortexStore, ss *store.StagingStore, opts DigestOptions) (*DigestResult, error) {
	res := &DigestResult{DryRun: opts.DryRun}

	// Stage 1: Fetch unprocessed chunks, deduplicate by content_hash, sanitize, detect error-to-recovery pairs.
	rawChunks, err := ss.ListUnprocessedChunks(ctx, cfg.Pipeline.MaxChunksPerDigest)
	if err != nil {
		return nil, fmt.Errorf("stage 1 list chunks: %w", err)
	}
	res.BatchSize = len(rawChunks)

	// Empty batch short-circuit: skip Stage 2 (WorkerClient) and Stage 3 entirely.
	if len(rawChunks) == 0 {
		if !opts.DryRun {
			purged, err := runStage4Cleanup(ctx, cfg, cs, ss, nil)
			if err != nil {
				return nil, err
			}
			res.PurgedExpired = purged
		}
		return res, nil
	}

	allBatchIDs := make([]string, 0, len(rawChunks))
	seenHashes := make(map[string]struct{}, len(rawChunks))
	uniqueChunks := make([]DigestChunk, 0, len(rawChunks))
	for _, c := range rawChunks {
		allBatchIDs = append(allBatchIDs, c.ID)
		if _, dup := seenHashes[c.ContentHash]; dup {
			res.Deduplicated++
			continue
		}
		seenHashes[c.ContentHash] = struct{}{}
		uniqueChunks = append(uniqueChunks, DigestChunk{
			ChunkID:   c.ID,
			SessionID: c.SessionID,
			Harness:   c.Harness,
			Workspace: c.Workspace,
			TurnIndex: c.TurnIndex,
			Role:      c.Role,
			ToolName:  c.ToolName,
			ExitCode:  c.ExitCode,
			Content:   SanitizeNoise(c.Content),
		})
	}
	res.UniqueChunks = len(uniqueChunks)

	hints := detectRecoveryHints(uniqueChunks)
	res.RecoveryHints = len(hints)

	// Lightweight existing memory context for refinements.
	existingEnts, _ := cs.ListEntities(ctx, "")
	entNames := make([]string, 0, len(existingEnts))
	for _, e := range existingEnts {
		entNames = append(entNames, e.CanonicalName)
	}
	existingRules, _ := cs.ListRules(ctx, "", "active")
	ruleTitles := make([]string, 0, len(existingRules))
	for _, r := range existingRules {
		ruleTitles = append(ruleTitles, r.Title)
	}

	// Stage 2: Call WorkerClient (errors abort BEFORE Stage 3/4 so processed remains 0).
	worker := opts.Worker
	if worker == nil {
		worker, err = NewWorkerClient(cfg.Pipeline)
		if err != nil {
			return nil, fmt.Errorf("stage 2 init worker: %w", err)
		}
	}

	resp, err := worker.Consolidate(ctx, DigestRequest{
		Chunks:           uniqueChunks,
		RecoveryHints:    hints,
		ExistingEntities: entNames,
		ExistingRules:    ruleTitles,
		SelfImprove:      cfg.Pipeline.SelfImprove,
	})
	if err != nil {
		return nil, fmt.Errorf("stage 2 consolidate: %w", err)
	}

	// Stage 3: Confidence-gated merge (or dry-run plan). Any error aborts BEFORE Stage 4.
	if err := applyConsolidation(ctx, cfg, cs, resp, opts.DryRun, res); err != nil {
		return nil, fmt.Errorf("stage 3 merge: %w", err)
	}

	if opts.DryRun {
		return res, nil
	}

	// Stage 4: Mark batch processed, purge TTL-expired chunks, optimize FTS, record timestamp.
	purged, err := runStage4Cleanup(ctx, cfg, cs, ss, allBatchIDs)
	if err != nil {
		return nil, err
	}
	res.PurgedExpired = purged

	// Optional non-fatal auto-sync after Stage 4 commits locally.
	if cfg.Sync.AutoSyncOnDigest {
		if !isSyncConfigured(cfg.Sync) {
			msg := fmt.Sprintf("auto-sync skipped: sync backend %q not configured", cfg.Sync.Backend)
			res.AutoSyncWarning = msg
			warnStderr(opts.Stderr, "%s", msg)
		} else if opts.AutoSync == nil {
			msg := fmt.Sprintf("auto-sync skipped: sync backend %q not attached", cfg.Sync.Backend)
			res.AutoSyncWarning = msg
			warnStderr(opts.Stderr, "%s", msg)
		} else if syncErr := opts.AutoSync(ctx); syncErr != nil {
			msg := fmt.Sprintf("auto-sync warning (local digest kept): %v", syncErr)
			res.AutoSyncWarning = msg
			warnStderr(opts.Stderr, "%s", msg)
		} else {
			res.AutoSynced = true
		}
	}

	return res, nil
}

func runStage4Cleanup(ctx context.Context, cfg *config.Config, cs *store.CortexStore, ss *store.StagingStore, batchIDs []string) (int, error) {
	if len(batchIDs) > 0 {
		if err := ss.MarkChunksProcessed(ctx, batchIDs); err != nil {
			return 0, fmt.Errorf("stage 4 mark processed: %w", err)
		}
	}
	cutoff := time.Now().UTC().Add(-time.Duration(cfg.Pipeline.StagingTTLHours) * time.Hour).Format(store.TimestampFormat)
	purged, err := ss.PurgeExpiredChunksWithOptions(ctx, cutoff, cfg.Pipeline.PurgeOnlyProcessed)
	if err != nil {
		return 0, fmt.Errorf("stage 4 ttl purge: %w", err)
	}
	if err := cs.OptimizeFTS(ctx); err != nil {
		return purged, fmt.Errorf("stage 4 optimize cortex_fts: %w", err)
	}
	if err := ss.OptimizeFTS(ctx); err != nil {
		return purged, fmt.Errorf("stage 4 optimize chunks_fts: %w", err)
	}
	if err := cs.SetSyncMeta(ctx, "last_digest_at", store.NowUTC()); err != nil {
		return purged, fmt.Errorf("stage 4 record last_digest_at: %w", err)
	}
	return purged, nil
}

func applyConsolidation(ctx context.Context, cfg *config.Config, cs *store.CortexStore, resp *DigestResponse, dryRun bool, res *DigestResult) error {
	if resp == nil {
		return nil
	}
	if err := validateDigestResponse(resp); err != nil {
		return err
	}
	threshold := cfg.Pipeline.AutoMergeConfidence

	var (
		plannedEntities     map[string]*store.EntityDetail
		plannedRulesByKey   map[string]*store.Rule
		plannedRulesByTitle map[string]*store.Rule
	)
	if dryRun {
		plannedEntities = make(map[string]*store.EntityDetail)
		plannedRulesByKey = make(map[string]*store.Rule)
		plannedRulesByTitle = make(map[string]*store.Rule)
	}
	recordPlannedEntity := func(ed *store.EntityDetail) {
		if !dryRun || ed == nil {
			return
		}
		plannedEntities[strings.ToLower(ed.Entity.CanonicalName)] = ed
		for _, a := range ed.Aliases {
			if strings.TrimSpace(a) != "" {
				plannedEntities[strings.ToLower(strings.TrimSpace(a))] = ed
			}
		}
	}
	lookupEntity := func(nameOrAlias string) (*store.EntityDetail, error) {
		if dryRun {
			if ed, ok := plannedEntities[strings.ToLower(strings.TrimSpace(nameOrAlias))]; ok {
				return ed, nil
			}
		}
		return cs.GetEntity(ctx, nameOrAlias)
	}
	lookupRuleByTitle := func(target string) (*store.Rule, error) {
		if dryRun {
			if r, ok := plannedRulesByTitle[strings.ToLower(strings.TrimSpace(target))]; ok {
				return r, nil
			}
		}
		return cs.FindRuleByIDOrTitle(ctx, target)
	}

	// 1. Entities
	for _, cand := range resp.EntitiesUpsert {
		name := strings.TrimSpace(cand.CanonicalName)
		if name == "" {
			continue
		}
		existing, err := lookupEntity(name)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}

		targetName := name
		if existing != nil {
			targetName = existing.Entity.CanonicalName
		}

		conflict := false
		if existing != nil && isProtectedSource(existing.Entity.Source) {
			if ct := strings.TrimSpace(cand.Type); ct != "" && ct != existing.Entity.Type {
				conflict = true
			}
			if csTrim := strings.TrimSpace(cand.Summary); csTrim != "" && csTrim != strings.TrimSpace(existing.Entity.Summary) {
				conflict = true
			}
			if !conflict {
				for k, v := range cand.Attributes {
					if cur, ok := existing.Entity.Attributes[k]; ok && cur != v {
						conflict = true
						break
					}
				}
			}
		}

		if conflict || cand.Confidence < threshold {
			queued := cand
			queued.CanonicalName = targetName
			rawJSON, err := json.Marshal(queued)
			if err != nil {
				return err
			}
			rejected, rerr := cs.HasRejectedRuleProposal(ctx, "entity_review", "global", targetName, string(rawJSON))
			if rerr != nil {
				return rerr
			}
			if rejected {
				continue
			}
			res.PendingQueued++
			if dryRun {
				res.Plan = append(res.Plan, fmt.Sprintf("queue entity_review: %s (conf=%.2f conflict=%t)", targetName, cand.Confidence, conflict))
				continue
			}
			conf := cand.Confidence
			if _, err := cs.AddRule(ctx, store.AddRuleInput{
				Category:   "entity_review",
				Title:      targetName,
				Content:    string(rawJSON),
				Scope:      "global",
				Confidence: &conf,
				Source:     "digest_auto",
				Status:     "pending_review",
			}); err != nil {
				return err
			}
			continue
		}

		res.EntitiesMerged++
		if dryRun {
			res.Plan = append(res.Plan, fmt.Sprintf("merge entity: %s (conf=%.2f)", targetName, cand.Confidence))
			attrs := make(map[string]string)
			var aliases []string
			ent := store.Entity{
				CanonicalName: targetName,
				Type:          cand.Type,
				Summary:       strings.TrimSpace(cand.Summary),
				Confidence:    cand.Confidence,
				Source:        "digest_auto",
			}
			if existing != nil {
				ent = existing.Entity
				for k, v := range existing.Entity.Attributes {
					attrs[k] = v
				}
				aliases = append(aliases, existing.Aliases...)
				if !isProtectedSource(existing.Entity.Source) {
					if strings.TrimSpace(cand.Type) != "" {
						ent.Type = cand.Type
					}
					if strings.TrimSpace(cand.Summary) != "" {
						ent.Summary = strings.TrimSpace(cand.Summary)
					}
					ent.Confidence = cand.Confidence
					ent.Source = "digest_auto"
				}
			}
			for k, v := range cand.Attributes {
				attrs[k] = v
			}
			aliases = append(aliases, cand.Aliases...)
			ent.Attributes = attrs
			recordPlannedEntity(&store.EntityDetail{Entity: ent, Aliases: aliases})
			continue
		}
		if existing != nil && isProtectedSource(existing.Entity.Source) {
			if len(cand.Attributes) == 0 && len(cand.Aliases) == 0 {
				continue
			}
			// Preserve protected source, summary, type, and confidence; only add non-conflicting attrs/aliases.
			conf := existing.Entity.Confidence
			if _, err := cs.SetEntity(ctx, store.SetEntityInput{
				CanonicalName: targetName,
				Type:          existing.Entity.Type,
				Summary:       nil,
				Attributes:    cand.Attributes,
				Aliases:       cand.Aliases,
				Confidence:    &conf,
				Source:        existing.Entity.Source,
			}); err != nil {
				return err
			}
			continue
		}
		var sumPtr *string
		if strings.TrimSpace(cand.Summary) != "" {
			s := strings.TrimSpace(cand.Summary)
			sumPtr = &s
		}
		conf := cand.Confidence
		if _, err := cs.SetEntity(ctx, store.SetEntityInput{
			CanonicalName: targetName,
			Type:          cand.Type,
			Summary:       sumPtr,
			Attributes:    cand.Attributes,
			Aliases:       cand.Aliases,
			Confidence:    &conf,
			Source:        "digest_auto",
		}); err != nil {
			return err
		}
	}

	// 2. Rules
	for _, rc := range resp.RulesUpsert {
		if err := applyRuleCandidate(ctx, cs, rc, threshold, dryRun, res, false, plannedRulesByKey, plannedRulesByTitle); err != nil {
			return err
		}
	}

	// 3. Lessons learned (when self_improve is enabled)
	if cfg.Pipeline.SelfImprove {
		for _, lc := range resp.LessonsLearned {
			rc := RuleCandidate{
				Category:   "lesson",
				Title:      lc.Title,
				Content:    lc.Content,
				Scope:      lc.Scope,
				Confidence: lc.Confidence,
			}
			if err := applyRuleCandidate(ctx, cs, rc, threshold, dryRun, res, true, plannedRulesByKey, plannedRulesByTitle); err != nil {
				return err
			}
		}
	}

	// 4. Refinements
	for _, ref := range resp.Refinements {
		tt := strings.TrimSpace(ref.TargetType)
		target := strings.TrimSpace(ref.TargetNameOrID)
		updated := strings.TrimSpace(ref.UpdatedSummary)
		if target == "" || updated == "" {
			continue
		}

		var (
			found      bool
			userDirect bool
			entDetail  *store.EntityDetail
			ruleTarget *store.Rule
		)
		switch tt {
		case "entity":
			d, err := lookupEntity(target)
			if err == nil {
				found = true
				entDetail = d
				userDirect = isProtectedSource(d.Entity.Source)
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		case "rule":
			r, err := lookupRuleByTitle(target)
			if err == nil {
				found = true
				ruleTarget = r
				userDirect = isProtectedSource(r.Source)
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		default:
			tt = "entity"
		}

		if found && !userDirect && ref.Confidence >= threshold {
			res.RefinementsMerged++
			if dryRun {
				res.Plan = append(res.Plan, fmt.Sprintf("apply refinement: %s:%s (conf=%.2f)", tt, target, ref.Confidence))
				if tt == "entity" && entDetail != nil {
					updatedEnt := *entDetail
					updatedEnt.Entity.Summary = updated
					updatedEnt.Entity.Confidence = ref.Confidence
					updatedEnt.Entity.Source = "digest_auto"
					recordPlannedEntity(&updatedEnt)
				} else if tt == "rule" && ruleTarget != nil {
					updatedRule := *ruleTarget
					updatedRule.Content = updated
					updatedRule.Confidence = ref.Confidence
					updatedRule.Source = "digest_auto"
					plannedRulesByTitle[strings.ToLower(updatedRule.Title)] = &updatedRule
					key := strings.ToLower(updatedRule.Category) + "|" + strings.ToLower(updatedRule.Scope) + "|" + strings.ToLower(updatedRule.Title)
					plannedRulesByKey[key] = &updatedRule
				}
				continue
			}
			conf := ref.Confidence
			if tt == "entity" {
				if _, err := cs.SetEntity(ctx, store.SetEntityInput{
					CanonicalName: entDetail.Entity.CanonicalName,
					Type:          entDetail.Entity.Type,
					Summary:       &updated,
					Confidence:    &conf,
					Source:        "digest_auto",
				}); err != nil {
					return err
				}
			} else {
				if _, err := cs.UpdateRule(ctx, ruleTarget.ID, "", updated, "", "active", "digest_auto", &conf); err != nil {
					return err
				}
			}
			continue
		}

		rawJSON, err := json.Marshal(ref)
		if err != nil {
			return err
		}
		rejected, rerr := cs.HasRejectedRuleProposal(ctx, "refinement_review", "global", tt+":"+target, string(rawJSON))
		if rerr != nil {
			return rerr
		}
		if rejected {
			continue
		}
		res.PendingQueued++
		if dryRun {
			res.Plan = append(res.Plan, fmt.Sprintf("queue refinement_review: %s:%s (conf=%.2f)", tt, target, ref.Confidence))
			continue
		}
		conf := ref.Confidence
		if _, err := cs.AddRule(ctx, store.AddRuleInput{
			Category:   "refinement_review",
			Title:      tt + ":" + target,
			Content:    string(rawJSON),
			Scope:      "global",
			Confidence: &conf,
			Source:     "digest_auto",
			Status:     "pending_review",
		}); err != nil {
			return err
		}
	}

	return nil
}

func isProtectedSource(source string) bool {
	return source == "user_direct" || source == "digest_reviewed"
}

func applyRuleCandidate(ctx context.Context, cs *store.CortexStore, rc RuleCandidate, threshold float64, dryRun bool, res *DigestResult, isLesson bool, plannedByKey, plannedByTitle map[string]*store.Rule) error {
	content := strings.TrimSpace(rc.Content)
	if content == "" {
		return nil
	}
	cat := strings.TrimSpace(rc.Category)
	if cat == "" {
		cat = "general"
	}
	scope := strings.TrimSpace(rc.Scope)
	if scope == "" {
		scope = "global"
	}
	title := strings.TrimSpace(rc.Title)
	if title == "" {
		words := strings.Fields(content)
		if len(words) > 6 {
			words = words[:6]
		}
		title = strings.Join(words, " ")
	}

	ruleKey := strings.ToLower(cat) + "|" + strings.ToLower(scope) + "|" + strings.ToLower(title)
	var existing *store.Rule
	var err error
	if dryRun && plannedByKey != nil {
		existing = plannedByKey[ruleKey]
	}
	if existing == nil {
		existing, err = cs.FindActiveRuleByKey(ctx, cat, title, scope)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}

	conflict := existing != nil && isProtectedSource(existing.Source) && strings.TrimSpace(existing.Content) != content
	if existing != nil && isProtectedSource(existing.Source) && !conflict {
		// Identical protected rule already active; do not duplicate or overwrite.
		return nil
	}
	if conflict || rc.Confidence < threshold {
		rejected, rerr := cs.HasRejectedRuleProposal(ctx, cat, scope, title, content)
		if rerr != nil {
			return rerr
		}
		if rejected {
			return nil
		}
		res.PendingQueued++
		if dryRun {
			res.Plan = append(res.Plan, fmt.Sprintf("queue rule (%s): %s (conf=%.2f conflict=%t)", cat, title, rc.Confidence, conflict))
			return nil
		}
		conf := rc.Confidence
		_, err := cs.AddRule(ctx, store.AddRuleInput{
			Category:   cat,
			Title:      title,
			Content:    content,
			Scope:      scope,
			Confidence: &conf,
			Source:     "digest_auto",
			Status:     "pending_review",
		})
		return err
	}

	if isLesson {
		res.LessonsMerged++
	} else {
		res.RulesMerged++
	}
	if dryRun {
		res.Plan = append(res.Plan, fmt.Sprintf("merge rule (%s): %s (conf=%.2f)", cat, title, rc.Confidence))
		planned := &store.Rule{
			Category:   cat,
			Title:      title,
			Content:    content,
			Scope:      scope,
			Confidence: rc.Confidence,
			Source:     "digest_auto",
			Status:     "active",
		}
		if plannedByKey != nil {
			plannedByKey[ruleKey] = planned
		}
		if plannedByTitle != nil {
			plannedByTitle[strings.ToLower(title)] = planned
		}
		return nil
	}

	conf := rc.Confidence
	if existing != nil && !isProtectedSource(existing.Source) {
		_, err := cs.UpdateRule(ctx, existing.ID, title, content, scope, "active", "digest_auto", &conf)
		return err
	}
	_, err = cs.AddRule(ctx, store.AddRuleInput{
		Category:   cat,
		Title:      title,
		Content:    content,
		Scope:      scope,
		Confidence: &conf,
		Source:     "digest_auto",
		Status:     "active",
	})
	return err
}

// SanitizeNoise strips ANSI escape sequences and collapses excessive whitespace.
func SanitizeNoise(s string) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(multiSpaceRe.ReplaceAllString(lines[i], " "))
	}
	cleaned := strings.Join(lines, "\n")
	cleaned = multiNewlineRe.ReplaceAllString(cleaned, "\n\n")
	return strings.TrimSpace(cleaned)
}

func detectRecoveryHints(chunks []DigestChunk) []RecoveryHint {
	var hints []RecoveryHint
	for i := 0; i < len(chunks); i++ {
		errChunk := chunks[i]
		if errChunk.ExitCode == nil || *errChunk.ExitCode == 0 {
			continue
		}
		for j := i + 1; j < len(chunks); j++ {
			recChunk := chunks[j]
			if recChunk.SessionID != errChunk.SessionID {
				break
			}
			if recChunk.ExitCode != nil && *recChunk.ExitCode == 0 {
				hints = append(hints, RecoveryHint{
					SessionID:         errChunk.SessionID,
					ErrorChunkID:      errChunk.ChunkID,
					ErrorTurnIndex:    errChunk.TurnIndex,
					ErrorExitCode:     *errChunk.ExitCode,
					ErrorSnippet:      clipSnippet(errChunk.Content, 160),
					RecoveryChunkID:   recChunk.ChunkID,
					RecoveryTurnIndex: recChunk.TurnIndex,
					RecoverySnippet:   clipSnippet(recChunk.Content, 160),
				})
				break
			}
		}
	}
	return hints
}

func clipSnippet(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars-3]) + "..."
}

func isSyncConfigured(sc config.SyncConfig) bool {
	switch sc.Backend {
	case "local":
		return strings.TrimSpace(sc.LocalDir) != ""
	case "ssh":
		return strings.TrimSpace(sc.SSHHost) != ""
	case "s3":
		return strings.TrimSpace(sc.S3Bucket) != ""
	case "turso":
		return strings.TrimSpace(sc.TursoURL) != ""
	default:
		return false
	}
}

func warnStderr(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "warning: "+format+"\n", args...)
}
