// Package tlog is Crib's witness log: an append-only list of sidecar payload hashes, a
// Merkle tree over them (RFC 6962 hashing), checkpoints in the C2SP tlog-checkpoint and
// signed-note formats, and witness cosignatures in the C2SP tlog-cosignature format.
//
// shortcut: Crib's own witnesses re-read the whole entry list; only network witnesses get consistency proofs. Move all to C2SP tlog-tiles and proofs when the log outgrows a git repo.
package tlog

import "crypto/sha256"

// Hash is a SHA-256 digest: an entry (the SHA-256 of a sidecar's DSSE payload) or a tree hash.
type Hash = [32]byte

func leafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out Hash
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r Hash) Hash {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// rootOf is the RFC 6962 Merkle Tree Hash of the given leaf hashes.
func rootOf(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := 1
	for k<<1 < len(leaves) {
		k <<= 1
	}
	return nodeHash(rootOf(leaves[:k]), rootOf(leaves[k:]))
}

// treeHashData hashes arbitrary leaf inputs. Used for the RFC 6962 test vectors.
func treeHashData(data [][]byte) Hash {
	leaves := make([]Hash, len(data))
	for i, d := range data {
		leaves[i] = leafHash(d)
	}
	return rootOf(leaves)
}

// TreeHash is the root over log entries, each entry's 32 bytes being one leaf.
func TreeHash(entries []Hash) Hash {
	leaves := make([]Hash, len(entries))
	for i := range entries {
		leaves[i] = leafHash(entries[i][:])
	}
	return rootOf(leaves)
}

// consistencyProof proves that the tree over entries extends the tree over the first old of
// them (RFC 6962, section 2.1.2). It is empty when old is 0 or every entry.
func consistencyProof(entries []Hash, old uint64) []Hash {
	if old == 0 || old >= uint64(len(entries)) {
		return nil
	}
	leaves := make([]Hash, len(entries))
	for i := range entries {
		leaves[i] = leafHash(entries[i][:])
	}
	return subProof(leaves, int(old), true)
}

// subProof is RFC 6962's SUBPROOF(m, D[n], b): whole says the verifier already holds the root
// of these leaves' first m, because they are the whole old tree.
func subProof(leaves []Hash, m int, whole bool) []Hash {
	if m == len(leaves) {
		if whole {
			return nil
		}
		return []Hash{rootOf(leaves)}
	}
	k := 1
	for k<<1 < len(leaves) {
		k <<= 1
	}
	if m <= k {
		return append(subProof(leaves[:k], m, whole), rootOf(leaves[k:]))
	}
	return append(subProof(leaves[k:], m-k, false), rootOf(leaves[:k]))
}

// treeBuilder computes RFC 6962 roots of a growing list in one pass: it keeps the roots of
// the perfect subtrees that make up the current size (a compact range), so each append is
// O(log n) and each root costs O(log n).
type treeBuilder struct {
	size  uint64
	nodes []Hash // perfect subtree roots, largest (leftmost) first
}

func (b *treeBuilder) add(entry Hash) {
	h := leafHash(entry[:])
	// Merge as many times as the new size has trailing zero bits.
	for s := b.size; s&1 == 1; s >>= 1 {
		h = nodeHash(b.nodes[len(b.nodes)-1], h)
		b.nodes = b.nodes[:len(b.nodes)-1]
	}
	b.nodes = append(b.nodes, h)
	b.size++
}

func (b *treeBuilder) root() Hash {
	if len(b.nodes) == 0 {
		return sha256.Sum256(nil)
	}
	h := b.nodes[len(b.nodes)-1]
	for i := len(b.nodes) - 2; i >= 0; i-- {
		h = nodeHash(b.nodes[i], h)
	}
	return h
}
