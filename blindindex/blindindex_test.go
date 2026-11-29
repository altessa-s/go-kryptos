// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

package blindindex_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/altessa-s/go-kryptos/blindindex"
	"github.com/altessa-s/go-kryptos/sealbox"
)

// Known-answer keys: the bytes 0..31 and 32..63. The vectors were computed independently with a reference HMAC-SHA-256,
// including the derivation of the MAC key.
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
		{"A address", keyA, keyAID, "example/v1", "https://example.com/feed.xml", "25a76bf785f02fdeedf4396a2884703024079ce3f69fec7c7e067790aa47b215"},
		{"A a|bc", keyA, keyAID, "a", "bc", "f3cc61b42f6b9c613fd269142dc315c3f8f7c55da42928870989ac54dad1aa9a"},
		{"A ab|c", keyA, keyAID, "ab", "c", "dcea3f372e71dd19177cc8155e00ec33f780206b9de9694f7b6afb3774f5033f"},
		{"B address", keyB, keyBID, "example/v1", "https://example.com/feed.xml", "401a76072b57fba33cc9eb6a1b55ddd7cc2260251b1b3ca54e125600f9652ec9"},
		{"B a|bc", keyB, keyBID, "a", "bc", "11421cc7a1231acd8fdfa0097f45172169cc57de86198c7e70f032de950ffa49"},
		{"B ab|c", keyB, keyBID, "ab", "c", "4f7950bd0ced3f4940475155d4776105715ec2ead58e9f40f00afc575f029764"},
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
		{KeyID: keyBID, Sum: unhex(t, "401a76072b57fba33cc9eb6a1b55ddd7cc2260251b1b3ca54e125600f9652ec9")},
		{KeyID: keyAID, Sum: unhex(t, "25a76bf785f02fdeedf4396a2884703024079ce3f69fec7c7e067790aa47b215")},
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

func TestEntryFoundAfterKeyMovesToPrevious(t *testing.T) {
	t.Parallel()

	first, err := blindindex.New(keyA)
	require.NoError(t, err)

	stored, err := first.Sum("d", []byte("v"))
	require.NoError(t, err)

	for _, idx := range mustIndexes(t, [][]string{{keyB, keyA}, {keyA, keyA}, {keyB, keyA, keyA}}) {
		cands, err := idx.Candidates("d", []byte("v"))
		require.NoError(t, err)
		require.Contains(t, cands, stored)
	}
}

func mustIndexes(t *testing.T, sets [][]string) []*blindindex.Index {
	t.Helper()

	out := make([]*blindindex.Index, 0, len(sets))

	for _, s := range sets {
		idx, err := blindindex.New(s[0], s[1:]...)
		require.NoError(t, err)

		out = append(out, idx)
	}

	return out
}

func TestBlankPreviousKeyFails(t *testing.T) {
	t.Parallel()

	for _, blank := range []string{"", "  "} {
		_, err := blindindex.New(keyA, blank)
		require.ErrorContains(t, err, "key 1")
	}
}

func TestEntryRedactsSum(t *testing.T) {
	t.Parallel()

	idx, err := blindindex.New(keyA)
	require.NoError(t, err)

	e, err := idx.Sum("d", []byte("v"))
	require.NoError(t, err)

	hexSum := hex.EncodeToString(e.Sum)
	want := "blindindex.Entry{KeyID:" + keyAID + ", Sum:<redacted>}"

	for _, got := range []string{e.String(), fmt.Sprintf("%v", e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e), fmt.Sprint(&e)} {
		require.Equal(t, want, got)
		require.NotContains(t, got, hexSum)
	}

	var buf bytes.Buffer

	slog.New(slog.NewJSONHandler(&buf, nil)).Info("m", "entry", e)
	require.Contains(t, buf.String(), `"sum":"<redacted>"`)
	require.NotContains(t, buf.String(), hexSum)
	require.Contains(t, buf.String(), keyAID)
}

func FuzzSum(f *testing.F) {
	f.Add("a", []byte("bc"), "ab", []byte("c"))
	f.Add("d", []byte(nil), "d", []byte{0})

	idx, err := blindindex.New(keyB, keyA)
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, d1 string, v1 []byte, d2 string, v2 []byte) {
		if d1 == "" || d2 == "" {
			t.Skip()
		}

		a, err := idx.Sum(d1, v1)
		require.NoError(t, err)
		require.Len(t, a.Sum, blindindex.SumLen)

		again, err := idx.Sum(d1, v1)
		require.NoError(t, err)
		require.Equal(t, a, again)

		cands, err := idx.Candidates(d1, v1)
		require.NoError(t, err)
		require.Equal(t, a, cands[0])

		b, err := idx.Sum(d2, v2)
		require.NoError(t, err)

		if d1 != d2 || !bytes.Equal(v1, v2) {
			require.NotEqual(t, a.Sum, b.Sum)
		} else {
			require.Equal(t, a.Sum, b.Sum)
		}
	})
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
