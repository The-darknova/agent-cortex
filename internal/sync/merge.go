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
	return s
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
		foldKey := strings.ToLower(e.CanonicalName)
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

	// Merge aliases by alias primary key via LWW, then remap entity_id and drop dangling rows.
	aliasMap := make(map[string]store.EntityAlias)
	if local != nil {
		for _, a := range local.Aliases {
			aliasMap[a.Alias] = a
		}
	}
	if remote != nil {
		for _, a := range remote.Aliases {
			cur, ok := aliasMap[a.Alias]
			if !ok || LWWWins(a.UpdatedAt, a.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				aliasMap[a.Alias] = a
			}
		}
	}
	aliases := make([]store.EntityAlias, 0, len(aliasMap))
	for _, a := range aliasMap {
		a.EntityID = resolveID(a.EntityID)
		if _, ok := survivingEntities[a.EntityID]; !ok {
			continue
		}
		aliases = append(aliases, a)
	}
	sort.Slice(aliases, func(i, j int) bool { return aliases[i].Alias < aliases[j].Alias })

	// Merge relations by id via LWW, remap endpoints, drop self-collapsing or dangling relations.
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
	relations := make([]store.Relation, 0, len(relMap))
	for _, r := range relMap {
		r.FromEntityID = resolveID(r.FromEntityID)
		r.ToEntityID = resolveID(r.ToEntityID)
		if r.FromEntityID == r.ToEntityID {
			continue
		}
		if _, ok := survivingEntities[r.FromEntityID]; !ok {
			continue
		}
		if _, ok := survivingEntities[r.ToEntityID]; !ok {
			continue
		}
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
