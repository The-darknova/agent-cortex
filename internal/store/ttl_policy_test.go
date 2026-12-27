package store

import (
	"context"
	"testing"
	"time"
)

func TestPurgeExpiredChunksOnlyProcessed(t *testing.T) {
	ctx := context.Background()
	ss, err := OpenStaging(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	chunks, err := ss.IngestChunks(ctx, "s-ttl", "generic", "", []ChunkInput{
		{Role: "user", Content: "old unprocessed chunk"},
		{Role: "user", Content: "old processed chunk"},
	})
	if err != nil || len(chunks) != 2 {
		t.Fatalf("IngestChunks = (%d, %v)", len(chunks), err)
	}
	if err := ss.MarkChunksProcessed(ctx, []string{chunks[1].ID}); err != nil {
		t.Fatal(err)
	}
	oldTS := time.Now().UTC().Add(-48 * time.Hour).Format(TimestampFormat)
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = ?`, oldTS); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-24 * time.Hour).Format(TimestampFormat)

	// onlyProcessed=true deletes only the processed expired chunk.
	deleted, err := ss.PurgeExpiredChunksWithOptions(ctx, cutoff, true)
	if err != nil || deleted != 1 {
		t.Fatalf("PurgeExpiredChunksWithOptions(true) = (%d, %v), want 1", deleted, err)
	}
	total, unproc, err := ss.Stats(ctx)
	if err != nil || total != 1 || unproc != 1 {
		t.Fatalf("after onlyProcessed purge: total=%d unproc=%d err=%v, want 1/1", total, unproc, err)
	}

	// onlyProcessed=false deletes the remaining expired unprocessed chunk.
	deleted, err = ss.PurgeExpiredChunksWithOptions(ctx, cutoff, false)
	if err != nil || deleted != 1 {
		t.Fatalf("PurgeExpiredChunksWithOptions(false) = (%d, %v), want 1", deleted, err)
	}
}
