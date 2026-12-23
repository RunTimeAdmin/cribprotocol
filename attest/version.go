package attest

import "runtime/debug"

// devVersion is the version of a build nobody stamped.
const devVersion = "0.1.0-dev"

// Version is crib's version. Every sidecar crib signs carries it, in the hashes.recomputed
// check's tool. A release build sets it with
//
//	go build -ldflags "-X github.com/RunTimeAdmin/cribprotocol/attest.Version=0.1.0" ./cmd/crib
//
// Otherwise a build from a git checkout adds its commit (see withCommit), so sidecars from
// different builds do not all claim the same version.
var Version = devVersion

// vcsCommit and vcsModified stand in for Go's own build info in a build that cannot read git,
// such as one in a container with no git (scripts/openface/attest-live.ps1). Set them with
//
//	-ldflags "-X github.com/RunTimeAdmin/cribprotocol/attest.vcsCommit=<40 hex> -X github.com/RunTimeAdmin/cribprotocol/attest.vcsModified=true"
var vcsCommit, vcsModified string

func init() {
	if Version != devVersion {
		return
	}
	if vcsCommit != "" {
		Version = withCommit(devVersion, &debug.BuildInfo{Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: vcsCommit}, {Key: "vcs.modified", Value: vcsModified},
		}})
	} else if info, ok := debug.ReadBuildInfo(); ok {
		Version = withCommit(devVersion, info)
	}
}

// withCommit appends the build's commit to v as semver build metadata: v+<12 hex>, and .dirty
// when git status showed anything, untracked files included. A build with no git information, such as a test
// binary or go install from the module proxy, keeps v as it is.
func withCommit(v string, info *debug.BuildInfo) string {
	var rev string
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) < 12 {
		return v
	}
	v += "+" + rev[:12]
	if dirty {
		v += ".dirty"
	}
	return v
}
