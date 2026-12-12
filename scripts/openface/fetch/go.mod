module github.com/RunTimeAdmin/cribprotocol/scripts/openface/fetch

go 1.27.5

// Pinned to the OpenFace commit reviewed on 2026-12-11. Bump only after re-reading pkg/manifest.
require (
	github.com/RunTimeAdmin/cribprotocol v0.0.0
	github.com/openface-ai/openface v0.0.0-20261211203650-fd43c9f529bc
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/RunTimeAdmin/cribprotocol => ../../..
