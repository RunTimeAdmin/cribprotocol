package dsse

import "testing"

func BenchmarkPAE(b *testing.B) {
	payload := make([]byte, 16<<20)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		PAE(InTotoPayloadType, payload)
	}
}
