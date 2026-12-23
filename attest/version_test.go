package attest

import (
	"runtime/debug"
	"testing"
)

func TestWithCommit(t *testing.T) {
	rev := "0814162c9c4354afc5d350c1cd4b7d4a6fa4a17d"
	set := func(kv ...string) *debug.BuildInfo {
		info := &debug.BuildInfo{}
		for i := 0; i < len(kv); i += 2 {
			info.Settings = append(info.Settings, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return info
	}
	for _, tc := range []struct {
		info *debug.BuildInfo
		want string
	}{
		{set(), devVersion},
		{set("vcs.revision", rev, "vcs.modified", "false"), devVersion + "+0814162c9c43"},
		{set("vcs.revision", rev, "vcs.modified", "true"), devVersion + "+0814162c9c43.dirty"},
		{set("vcs.revision", "abc"), devVersion},
	} {
		if got := withCommit(devVersion, tc.info); got != tc.want {
			t.Errorf("withCommit = %q, want %q", got, tc.want)
		}
	}
	// A test binary has no git information, so sidecars signed in tests keep the plain version.
	if Version != devVersion {
		t.Errorf("Version in a test binary = %q, want %q", Version, devVersion)
	}
}
