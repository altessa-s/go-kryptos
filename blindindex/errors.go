// Copyright 2021-2026 ALTESSA SOLUTIONS INC. All rights reserved.
// Use of this source code is governed by license that can be found in
// the LICENSE file.

package blindindex

import "errors"

var (
	// ErrNoKey reports an index without a configured key: a nil [Index], or a zero Index not built by [New].
	ErrNoKey = errors.New("blindindex: no key is configured")
	// ErrKeyIDCollision reports two different keys given to [New] that share a key ID ([sealbox.KeyID]).
	ErrKeyIDCollision = errors.New("blindindex: two different keys share a key ID")
	// ErrNoDomain reports an empty domain: a fingerprint is always bound to the purpose it is computed for.
	ErrNoDomain = errors.New("blindindex: the domain is empty")
)
