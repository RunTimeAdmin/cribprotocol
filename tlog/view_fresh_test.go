package tlog

import (
	"testing"
	"time"
)

func TestFreshWitnesses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	v := &View{latest: map[string][]time.Time{
		"recent":   {now.Add(-30 * time.Minute)},
		"old":      {now.Add(-3 * time.Hour)},
		"future":   {now.Add(time.Hour)}, // a broken clock proves nothing
		"skewed":   {now.Add(2 * time.Minute)},
		"boundary": {now.Add(-time.Hour)},
		// Its clock was ahead once and is right now: the right time counts.
		"recovered":     {now.Add(time.Hour), now.Add(-time.Minute)},
		"recovered-old": {now.Add(time.Hour), now.Add(-3 * time.Hour)},
	}}
	if got := v.FreshWitnesses(now, time.Hour); got != 4 {
		t.Fatalf("FreshWitnesses = %d, want 4 (recent, skewed, boundary, recovered)", got)
	}
}
