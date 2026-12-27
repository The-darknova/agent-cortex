package execproxy

import (
	"testing"

	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestCheckTargetScope(t *testing.T) {
	target := &store.EntityDetail{
		Entity:  store.Entity{CanonicalName: "prod-api"},
		Aliases: []string{"api01", "ProdEdge"},
	}

	cases := []struct {
		name    string
		scope   string
		target  *store.EntityDetail
		wantErr bool
	}{
		{"nil target allows any scope", "prod", nil, false},
		{"global scope allowed", "global", target, false},
		{"empty scope treated as global", "", target, false},
		{"exact canonical match", "prod-api", target, false},
		{"case insensitive canonical match", "PROD-API", target, false},
		{"alias match", "api01", target, false},
		{"case insensitive alias match", "prodedge", target, false},
		{"mismatched scope rejected", "dev", target, true},
		{"other host rejected", "staging-api", target, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckTargetScope(tc.scope, tc.target)
			if tc.wantErr && err == nil {
				t.Fatalf("CheckTargetScope(%q) expected error, got nil", tc.scope)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("CheckTargetScope(%q) unexpected error: %v", tc.scope, err)
			}
		})
	}
}
