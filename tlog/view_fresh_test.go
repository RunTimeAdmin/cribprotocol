package tlog

import (
	"testing"
	"time"
)

func TestFreshWitnesses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	v := &View{Latest: map[string]time.Time{
		"recent":   now.Add(-30 * time.Minute),
		"old":      now.Add(-3 * time.Hour),
		"future":   now.Add(time.Hour), // a broken clock proves nothing
		"skewed":   now.Add(2 * time.Minute),
		"boundary": now.Add(-time.Hour),
	}}
	if got := v.FreshWitnesses(now, time.Hour); got != 3 {
		t.Fatalf("FreshWitnesses = %d, want 3 (recent, skewed, boundary)", got)
	}
}
