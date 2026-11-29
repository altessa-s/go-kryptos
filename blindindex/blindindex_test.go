// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

package blindindex_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/altessa-s/go-kryptos/blindindex"
	"github.com/altessa-s/go-kryptos/sealbox"
)

// Known-answer keys: the bytes 0..31 and 32..63. The vectors were computed independently with a reference HMAC-SHA-256.
const (
	keyA   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	keyAID = "630dcd2966c43366"
	keyB   = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
	keyBID = "72dbb7336c767800"
)

func newKey(t testing.TB) string {
	t.Helper()

	k := make([]byte, sealbox.KeyLen)
	_, err := rand.Read(k)
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(k)
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func TestKnownAnswers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		key    string
		keyID  string
		domain string
		value  string
		want   string
	}{
		{"A address", keyA, keyAID, "example/v1", "https://example.com/feed.xml", "d3b0bb8b230ad2b15382f8d0dc682746cfa7193dae54ab9663438e11f1ad1f3d"},
		{"A a|bc", keyA, keyAID, "a", "bc", "3bddf4bc854ae05364f6353a7ec018de74fb1fe6bb599207f172368d9490b9dd"},
		{"A ab|c", keyA, keyAID, "ab", "c", "17eca1f3cf4e1f92cd415f54de5121e367cbc209edff96da287c5cd432cf9a46"},
		{"B address", keyB, keyBID, "example/v1", "https://example.com/feed.xml", "f56efdc4fdfd98593b48e0ad425a10d08876b4c3c89de2a7577deebf125e012a"},
		{"B a|bc", keyB, keyBID, "a", "bc", "19a0bfb77f2eb1c909d377e1ad5cb0f2c016af7c055dc2bb99857b9f1e07af09"},
		{"B ab|c", keyB, keyBID, "ab", "c", "b8a48e537142d9852e3631666b74626ec540bb7b3023ae004f327ee905f7efc3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			idx, err := blindindex.New(tt.key)
			require.NoError(t, err)

			got, err := idx.Sum(tt.domain, []byte(tt.value))
			require.NoError(t, err)
			require.Equal(t, tt.keyID, got.KeyID)
			require.Equal(t, unhex(t, tt.want), got.Sum)
			require.Len(t, got.Sum, blindindex.SumLen)
		})
	}
}

func TestKeyIDsMatchSealbox(t *testing.T) {
	t.Parallel()

	key, err := base64.StdEncoding.DecodeString(keyA)
	require.NoError(t, err)
	require.Equal(t, keyAID, sealbox.KeyID(key))
}

func TestSumIsDeterministicAndSeparated(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(newKey(t))
	require.NoError(t, err)

	a, err := idx.Sum("d1", []byte("v"))
	require.NoError(t, err)
	b, err := idx.Sum("d1", []byte("v"))
	require.NoError(t, err)
	require.Equal(t, a, b)

	other, err := idx.Sum("d2", []byte("v"))
	require.NoError(t, err)
	require.NotEqual(t, a.Sum, other.Sum, "the domain separates fingerprints")

	// The length prefixes keep the boundary between domain and value unambiguous.
	x, err := idx.Sum("a", []byte("bc"))
	require.NoError(t, err)
	y, err := idx.Sum("ab", []byte("c"))
	require.NoError(t, err)
	require.NotEqual(t, x.Sum, y.Sum)

	empty, err := idx.Sum("d1", nil)
	require.NoError(t, err)
	require.NotEqual(t, a.Sum, empty.Sum)
}

func TestSumReturnsFreshSlices(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(newKey(t))
	require.NoError(t, err)

	a, err := idx.Sum("d", []byte("v"))
	require.NoError(t, err)

	want := append([]byte(nil), a.Sum...)
	clear(a.Sum)

	b, err := idx.Sum("d", []byte("v"))
	require.NoError(t, err)
	require.Equal(t, want, b.Sum)
}

func TestCandidatesCurrentFirst(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(keyB, keyA)
	require.NoError(t, err)

	got, err := idx.Candidates("example/v1", []byte("https://example.com/feed.xml"))
	require.NoError(t, err)
	require.Equal(t, []blindindex.Entry{
		{KeyID: keyBID, Sum: unhex(t, "f56efdc4fdfd98593b48e0ad425a10d08876b4c3c89de2a7577deebf125e012a")},
		{KeyID: keyAID, Sum: unhex(t, "d3b0bb8b230ad2b15382f8d0dc682746cfa7193dae54ab9663438e11f1ad1f3d")},
	}, got)

	sum, err := idx.Sum("example/v1", []byte("https://example.com/feed.xml"))
	require.NoError(t, err)
	require.Equal(t, got[0], sum)
}

func TestRotation(t *testing.T) {
	t.Parallel()

	before, err := blindindex.New(keyA)
	require.NoError(t, err)

	stored, err := before.Sum("d", []byte("v"))
	require.NoError(t, err)

	after, err := blindindex.New(keyB, keyA)
	require.NoError(t, err)
	require.False(t, after.Current(stored.KeyID))

	found := false

	cands, err := after.Candidates("d", []byte("v"))
	require.NoError(t, err)

	for _, c := range cands {
		if c.KeyID == stored.KeyID && string(c.Sum) == string(stored.Sum) {
			found = true
		}
	}

	require.True(t, found, "a fingerprint computed before the rotation is among the candidates")
	require.True(t, after.Current(keyBID))
	require.False(t, after.Current(""))
}

func TestDuplicateKeysKeptOnce(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(keyA, " "+keyA+"\n", keyB, keyB)
	require.NoError(t, err)

	got, err := idx.Candidates("d", []byte("v"))
	require.NoError(t, err)
	require.Len(t, got, 2)
}

func TestNilIndexHasNoKey(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"", "  \n"} {
		idx, err := blindindex.New(key, keyA)
		require.NoError(t, err)
		require.Nil(t, idx, "an empty key yields a nil index")

		_, err = idx.Sum("d", []byte("v"))
		require.ErrorIs(t, err, blindindex.ErrNoKey)

		_, err = idx.Candidates("d", []byte("v"))
		require.ErrorIs(t, err, blindindex.ErrNoKey)

		require.False(t, idx.Current(keyAID))
	}

	var zero blindindex.Index

	_, err := zero.Sum("d", []byte("v"))
	require.ErrorIs(t, err, blindindex.ErrNoKey)
	require.False(t, zero.Current(""))
}

func TestEmptyDomainRejected(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(keyA)
	require.NoError(t, err)

	_, err = idx.Sum("", []byte("v"))
	require.ErrorIs(t, err, blindindex.ErrNoDomain)

	_, err = idx.Candidates("", []byte("v"))
	require.ErrorIs(t, err, blindindex.ErrNoDomain)
}

func TestMalformedKeysNamePosition(t *testing.T) {
	t.Parallel()

	short := base64.StdEncoding.EncodeToString([]byte("short"))
	secret := "!!not-base64-secret!!"

	_, err := blindindex.New(short)
	require.ErrorContains(t, err, "key 0")
	require.ErrorContains(t, err, "5 bytes, want 32")

	_, err = blindindex.New(keyA, secret)
	require.ErrorContains(t, err, "key 1")
	require.NotContains(t, err.Error(), secret)
	require.False(t, strings.Contains(err.Error(), keyA))
}

func TestKeyIDCollision(t *testing.T) {
	t.Parallel()

	constant := func([]byte) string { return "same" }

	_, err := blindindex.NewWithKeyID(constant, keyA, keyB)
	require.ErrorIs(t, err, blindindex.ErrKeyIDCollision)
	require.ErrorContains(t, err, "key 0 and key 1")

	idx, err := blindindex.NewWithKeyID(constant, keyA, keyA)
	require.NoError(t, err)
	require.True(t, idx.Current("same"))
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(keyB, keyA)
	require.NoError(t, err)

	want, err := idx.Sum("d", []byte("v"))
	require.NoError(t, err)

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 100 {
				got, err := idx.Sum("d", []byte("v"))
				if err != nil || string(got.Sum) != string(want.Sum) {
					t.Error("fingerprint differs between goroutines")
					return
				}
			}
		})
	}

	wg.Wait()
}
