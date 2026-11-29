// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

package blindindex

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/altessa-s/go-kryptos/sealbox"
)

// SumLen is the length of a fingerprint in bytes (HMAC-SHA-256).
const SumLen = sha256.Size

// Entry is a fingerprint: the identifier of the key it was computed with and the HMAC itself.
type Entry struct {
	// KeyID identifies the key the fingerprint was computed with ([sealbox.KeyID]).
	KeyID string
	// Sum is the HMAC-SHA-256 of the domain and the value ([SumLen] bytes).
	Sum []byte
}

// Index computes keyed deterministic fingerprints. The current key computes new fingerprints; previous keys only reproduce the
// fingerprints computed before a rotation. A nil Index, or a zero Index not built by [New], has no key: every method but [Index.Current]
// fails with [ErrNoKey]. An Index is immutable and safe for concurrent use.
type Index struct {
	// keys holds the distinct keys, the current one first.
	keys []keyed
}

type keyed struct {
	id  string
	key []byte
}

// New returns an index fingerprinting with current and reproducing the fingerprints of previous. Keys are standard base64 encodings of
// 32-byte values with the format of [sealbox.New]; surrounding whitespace is ignored. An empty (or blank) current key returns a nil
// index and no error: no key is configured; the methods of the nil index report [ErrNoKey]. A malformed key fails with an error naming
// its position (0 = current), never its value. The same key given more than once is accepted and kept once. Two different keys with the
// same [sealbox.KeyID] fail with [ErrKeyIDCollision], naming both positions.
func New(current string, previous ...string) (*Index, error) {
	return newIndex(sealbox.KeyID, current, previous...)
}

// newIndex implements [New] with keyID deriving the key identifiers, so that a key ID collision can be exercised in tests.
func newIndex(keyID func(key []byte) string, current string, previous ...string) (*Index, error) {
	if strings.TrimSpace(current) == "" {
		return nil, nil //nolint:nilnil // no key configured is not an error: the nil index reports ErrNoKey
	}

	type loaded struct {
		key []byte
		pos int
	}

	keys := make([]keyed, 0, 1+len(previous))
	seen := make(map[string]loaded, 1+len(previous))

	for i, k := range append([]string{current}, previous...) {
		key, err := load(k)
		if err != nil {
			return nil, fmt.Errorf("blindindex: key %d: %w", i, err)
		}

		id := keyID(key)

		if prev, ok := seen[id]; ok {
			if subtle.ConstantTimeCompare(prev.key, key) != 1 {
				return nil, fmt.Errorf("%w: key %d and key %d", ErrKeyIDCollision, prev.pos, i)
			}

			continue
		}

		seen[id] = loaded{key: key, pos: i}
		keys = append(keys, keyed{id: id, key: key})
	}

	return &Index{keys: keys}, nil
}

func load(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("not base64: %w", err)
	}

	if len(key) != sealbox.KeyLen {
		return nil, fmt.Errorf("%d bytes, want %d", len(key), sealbox.KeyLen)
	}

	return key, nil
}

// Sum returns the fingerprint of value under the current key. The input of the HMAC is the domain and the value, each preceded by its
// length as a big-endian uint64, so no two pairs of (domain, value) share an input. The domain names the purpose of the fingerprint
// (for example "app/address/v1") and must not be empty: equal values in different domains have unrelated fingerprints.
func (i *Index) Sum(domain string, value []byte) (Entry, error) {
	if i.unset() {
		return Entry{}, ErrNoKey
	}

	if domain == "" {
		return Entry{}, ErrNoDomain
	}

	return i.keys[0].sum(domain, value), nil
}

// Candidates returns the fingerprints of value under every configured key, the current key first and the previous keys in the order
// given to [New]. A lookup that tries each candidate finds a record whose fingerprint was computed before a rotation.
func (i *Index) Candidates(domain string, value []byte) ([]Entry, error) {
	if i.unset() {
		return nil, ErrNoKey
	}

	if domain == "" {
		return nil, ErrNoDomain
	}

	out := make([]Entry, len(i.keys))
	for n, k := range i.keys {
		out[n] = k.sum(domain, value)
	}

	return out, nil
}

// Current reports whether a fingerprint with the key ID keyID was computed with the current key. Records for which it is false should be
// fingerprinted again, after which the previous key can eventually be dropped. The key ID is not secret.
func (i *Index) Current(keyID string) bool {
	return !i.unset() && keyID == i.keys[0].id
}

// unset reports whether the index has no key: a nil index, or a zero Index not built by [New].
func (i *Index) unset() bool {
	return i == nil || len(i.keys) == 0
}

func (k keyed) sum(domain string, value []byte) Entry {
	var n [8]byte

	mac := hmac.New(sha256.New, k.key)

	binary.BigEndian.PutUint64(n[:], uint64(len(domain)))
	mac.Write(n[:])
	mac.Write([]byte(domain))

	binary.BigEndian.PutUint64(n[:], uint64(len(value)))
	mac.Write(n[:])
	mac.Write(value)

	return Entry{KeyID: k.id, Sum: mac.Sum(nil)}
}
