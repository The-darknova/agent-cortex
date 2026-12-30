package sync

import (
	"sort"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
)

// LWWWins reports whether the candidate record wins over the incumbent record
// using fixed-width UTC UpdatedAt comparison with lexicographical DeviceID tie-breaking.
func LWWWins(candUpdatedAt, candDeviceID, curUpdatedAt, curDeviceID string) bool {
	cTime := normTS(candUpdatedAt)
	kTime := normTS(curUpdatedAt)
	if cTime != kTime {
		return cTime > kTime
	}
	return candDeviceID > curDeviceID
}

func normTS(s string) string {
	if n, err := store.NormalizeTimestamp(s); err == nil {
		return n
	}
	return ""
}

// MergeSnapshots deterministically merges local and remote snapshots using row-level LWW,
// resolving canonical_name collisions across distinct entity IDs and remapping child foreign keys.
func MergeSnapshots(local, remote *SyncSnapshot) *store.MergedSnapshotData {
	localIDs := make(map[string]struct{})
	byID := make(map[string]store.Entity)

	if local != nil {
		for _, e := range local.Entities {
			localIDs[e.ID] = struct{}{}
			byID[e.ID] = e
		}
	}
	if remote != nil {
		for _, e := range remote.Entities {
			cur, ok := byID[e.ID]
			if !ok || LWWWins(e.UpdatedAt, e.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				byID[e.ID] = e
			}
		}
	}

	// Resolve canonical_name collisions (Unicode case-insensitive) across distinct entity IDs via LWW.
	byName := make(map[string]store.Entity, len(byID))
	remap := make(map[string]string)
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := byID[id]
		foldKey := strings.ToLower(strings.TrimSpace(e.CanonicalName))
		cur, ok := byName[foldKey]
		if !ok {
			byName[foldKey] = e
			continue
		}
		if LWWWins(e.UpdatedAt, e.DeviceID, cur.UpdatedAt, cur.DeviceID) {
			remap[cur.ID] = e.ID
			byName[foldKey] = e
		} else {
			remap[e.ID] = cur.ID
		}
	}

	resolveID := func(id string) string {
		seen := make(map[string]struct{})
		for {
			if _, loop := seen[id]; loop {
				return id
			}
			seen[id] = struct{}{}
			next, ok := remap[id]
			if !ok || next == id {
				return id
			}
			id = next
		}
	}

	survivingEntities := make(map[string]store.Entity, len(byName))
	entities := make([]store.Entity, 0, len(byName))
	for _, e := range byName {
		survivingEntities[e.ID] = e
		entities = append(entities, e)
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].ID < entities[j].ID })

	var loserIDs []string
	for loserID := range remap {
		if _, wasLocal := localIDs[loserID]; wasLocal {
			loserIDs = append(loserIDs, loserID)
		}
	}
	sort.Strings(loserIDs)

	// Merge aliases by case-insensitive trimmed alias via LWW, remap entity_id,
	// drop dangling rows, and propagate surviving entity tombstones when older/equal.
	aliasMap := make(map[string]store.EntityAlias)
	if local != nil {
		for _, a := range local.Aliases {
			k := strings.ToLower(strings.TrimSpace(a.Alias))
			cur, ok := aliasMap[k]
			if !ok || LWWWins(a.UpdatedAt, a.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				aliasMap[k] = a
			}
		}
	}
	if remote != nil {
		for _, a := range remote.Aliases {
			k := strings.ToLower(strings.TrimSpace(a.Alias))
			cur, ok := aliasMap[k]
			if !ok || LWWWins(a.UpdatedAt, a.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				aliasMap[k] = a
			}
		}
	}
	aliases := make([]store.EntityAlias, 0, len(aliasMap))
	for _, a := range aliasMap {
		a.EntityID = resolveID(a.EntityID)
		owner, ok := survivingEntities[a.EntityID]
		if !ok {
			continue
		}
		if owner.DeletedAt != nil && a.DeletedAt == nil && normTS(a.UpdatedAt) <= normTS(*owner.DeletedAt) {
			del := *owner.DeletedAt
			a.DeletedAt = &del
		}
		aliases = append(aliases, a)
	}
	sort.Slice(aliases, func(i, j int) bool { return aliases[i].Alias < aliases[j].Alias })

	// Merge relations by id via LWW, remap endpoints, drop self-collapsing or dangling relations,
	// and deduplicate active edges by (from, to, LOWER(relation_type)) via LWW.
	relMap := make(map[string]store.Relation)
	if local != nil {
		for _, r := range local.Relations {
			relMap[r.ID] = r
		}
	}
	if remote != nil {
		for _, r := range remote.Relations {
			cur, ok := relMap[r.ID]
			if !ok || LWWWins(r.UpdatedAt, r.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				relMap[r.ID] = r
			}
		}
	}
	type edgeKey struct {
		from, to, typ string
	}
	activeEdgeWinner := make(map[edgeKey]store.Relation)
	relations := make([]store.Relation, 0, len(relMap))
	for _, r := range relMap {
		r.FromEntityID = resolveID(r.FromEntityID)
		r.ToEntityID = resolveID(r.ToEntityID)
		if r.FromEntityID == r.ToEntityID {
			continue
		}
		fromEnt, okFrom := survivingEntities[r.FromEntityID]
		toEnt, okTo := survivingEntities[r.ToEntityID]
		if !okFrom || !okTo {
			continue
		}
		if r.DeletedAt == nil {
			if fromEnt.DeletedAt != nil && normTS(r.UpdatedAt) <= normTS(*fromEnt.DeletedAt) {
				del := *fromEnt.DeletedAt
				r.DeletedAt = &del
			} else if toEnt.DeletedAt != nil && normTS(r.UpdatedAt) <= normTS(*toEnt.DeletedAt) {
				del := *toEnt.DeletedAt
				r.DeletedAt = &del
			}
		}
		if r.DeletedAt != nil {
			relations = append(relations, r)
			continue
		}
		ek := edgeKey{from: r.FromEntityID, to: r.ToEntityID, typ: strings.ToLower(strings.TrimSpace(r.RelationType))}
		if cur, exists := activeEdgeWinner[ek]; !exists || LWWWins(r.UpdatedAt, r.DeviceID, cur.UpdatedAt, cur.DeviceID) {
			activeEdgeWinner[ek] = r
		}
	}
	for _, r := range activeEdgeWinner {
		relations = append(relations, r)
	}
	sort.Slice(relations, func(i, j int) bool { return relations[i].ID < relations[j].ID })

	// Merge rules by id via LWW.
	ruleMap := make(map[string]store.Rule)
	if local != nil {
		for _, r := range local.Rules {
			ruleMap[r.ID] = r
		}
	}
	if remote != nil {
		for _, r := range remote.Rules {
			cur, ok := ruleMap[r.ID]
			if !ok || LWWWins(r.UpdatedAt, r.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				ruleMap[r.ID] = r
			}
		}
	}
	rules := make([]store.Rule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return &store.MergedSnapshotData{
		Entities:       entities,
		Aliases:        aliases,
		Relations:      relations,
		Rules:          rules,
		LoserEntityIDs: loserIDs,
	}
}
