// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

package blindindex_test

import (
	"testing"

	"github.com/altessa-s/go-kryptos/blindindex"
)

func BenchmarkSum(b *testing.B) {
	idx, err := blindindex.New(newKey(b))
	if err != nil {
		b.Fatal(err)
	}

	value := []byte("https://example.com/feeds/news.xml")

	b.ReportAllocs()

	for b.Loop() {
		if _, err := idx.Sum("example/v1", value); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCandidates(b *testing.B) {
	idx, err := blindindex.New(newKey(b), newKey(b), newKey(b))
	if err != nil {
		b.Fatal(err)
	}

	value := []byte("https://example.com/feeds/news.xml")

	b.ReportAllocs()

	for b.Loop() {
		if _, err := idx.Candidates("example/v1", value); err != nil {
			b.Fatal(err)
		}
	}
}
