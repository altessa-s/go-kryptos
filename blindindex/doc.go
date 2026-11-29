// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

// Package blindindex computes keyed deterministic fingerprints (blind indexes) of values that are stored encrypted, so that equal
// values can be found, or kept unique, without decrypting anything.
//
// # What a fingerprint is
//
// The fingerprint of a value is HMAC-SHA-256 under a secret key over the domain and the value, each preceded by its length as a
// big-endian uint64 (8 bytes):
//
//	HMAC(key, len(domain) || domain || len(value) || value)
//
// The key that computes the HMAC is derived from the raw key once, in [New]: macKey = HMAC-SHA-256(rawKey, "go-kryptos/blindindex/v1").
// The derivation is part of the stable format: known-answer vectors pin it, and the same raw key used for another purpose yields
// unrelated fingerprints. The key identifier is still that of the raw key.
//
// The domain names the purpose of the fingerprint (for example "app/address/v1"); the length prefixes make the input unambiguous, so
// equal values in different domains, and different splits of the same bytes, have unrelated fingerprints. The result is 32 bytes.
//
// A fingerprint is not secret-equivalent to its value: whoever holds the key can test guesses against it. Use a key dedicated to
// fingerprints, never one that seals values with [github.com/altessa-s/go-kryptos/sealbox]; never return or log a fingerprint.
// Compare fingerprints in the database (a unique index), or in constant time ([crypto/subtle]).
//
// # Keys and rotation
//
// [New] takes the current key and any number of previous ones, in the key format and with the key identifiers of
// [github.com/altessa-s/go-kryptos/sealbox]: standard base64 of 32 random bytes, identified by [sealbox.KeyID]. New fingerprints are
// always computed under the current key ([Index.Sum]). A lookup computes [Index.Candidates], the fingerprints under the current key
// first and then under each previous key, so a record fingerprinted before a rotation is still found. [Index.Current] tells whether a
// stored [Entry] uses the current key; re-fingerprint the records for which it is false, after which the previous key can be dropped.
// A blank previous key is an error naming its position. An empty current key yields a nil [*Index]: the methods fail with [ErrNoKey],
// so a service can run without the feature configured.
//
// # Usage
//
//	idx, err := blindindex.New(cfg.Key, cfg.PreviousKeys...)
//	if err != nil {
//	    return err
//	}
//	entry, err := idx.Sum("app/address/v1", []byte(address))
//	// store entry.KeyID and entry.Sum
//	candidates, err := idx.Candidates("app/address/v1", []byte(address))
//	// look every candidate up
package blindindex
