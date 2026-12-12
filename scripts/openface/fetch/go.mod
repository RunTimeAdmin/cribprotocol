module github.com/RunTimeAdmin/cribprotocol/scripts/openface/fetch

go 1.27.5

// Pinned to OpenFace v0.3.5 (ac996d4), reviewed on 2026-12-12. Bump only after re-reading pkg/manifest.
require (
	github.com/RunTimeAdmin/cribprotocol v0.0.0
	github.com/openface-ai/openface v0.3.5
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/RunTimeAdmin/cribprotocol => ../../..
