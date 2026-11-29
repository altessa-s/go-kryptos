# blindindex

```go
import "github.com/altessa-s/go-kryptos/blindindex"
```

Keyed deterministic fingerprints (blind indexes) of values stored encrypted: equal values are found, or kept unique, without decrypting
anything. The key format and key identifiers are those of [`sealbox`](../sealbox/README.md); the keys must be different from the sealing keys.

## Key types

| Symbol                         | Description                                                                                                  |
|--------------------------------|--------------------------------------------------------------------------------------------------------------|
| `New(current, prev...)`        | Builds an `*Index`; an empty current key returns a nil index (no error): its methods fail with `ErrNoKey`, `Current` reports false. A key given twice is kept once; two different keys with the same key ID fail with `ErrKeyIDCollision` |
| `Index.Sum(domain, value)`     | Fingerprint under the current key                                                                             |
| `Index.Candidates(domain, value)` | Fingerprints under every key, the current one first, then the previous keys in the order given            |
| `Index.Current(keyID)`         | Whether a fingerprint with that key ID was computed with the current key (re-fingerprint those that were not) |
| `Entry`                        | `KeyID`, `Sum` (32 bytes) — store both                                                                        |
| `SumLen`                       | Length of a fingerprint: 32                                                                                   |

## Format

`macKey = HMAC-SHA-256(rawKey, "go-kryptos/blindindex/v1")` (derived once per key; part of the stable format),
`Sum = HMAC-SHA-256(macKey, uint64be(len(domain)) || domain || uint64be(len(value)) || value)`, `KeyID = hex(sha256(rawKey))[:16]`
(`sealbox.KeyID`). The domain must not be empty. The format is stable; known-answer vectors pin it.

`Entry` prints, formats (`%v`, `%#v`) and logs (`slog`) with `Sum` redacted.

A blank previous key is an error naming its position (`New(keyA, "")` fails with `key 1`); only the current key may be empty.

## Rotation

1. Generate a new key (`openssl rand -base64 32`), configure it as current and move the old key to the previous keys.
2. Look records up with `Candidates`; write new records with `Sum`. Re-fingerprint records for which `Current(entry.KeyID)` is false when they
   are next read or saved (or in a background pass).
3. Drop the old key once no stored fingerprint uses it. A record still fingerprinted under a removed key is no longer found by value.

## Security notes

- A fingerprint is not secret-equivalent to its value: a holder of the key can test guesses. Keep the key out of reach of the database,
  never return or log a fingerprint, and use a key dedicated to fingerprints.
- Compare fingerprints in the database (a unique index) or with `crypto/subtle`; `Current` compares public key identifiers only.
- Deterministic fingerprints reveal which records share a value to anyone who can read the column. Choose the domain per purpose and
  version it (`"app/address/v1"`).

## Errors

| Error               | Meaning                                                         |
|---------------------|-----------------------------------------------------------------|
| `ErrNoKey`          | No key configured (nil index, or a zero `Index` not built by `New`) |
| `ErrKeyIDCollision` | `New` was given two different keys with the same key ID         |
| `ErrNoDomain`       | The domain is empty                                             |

Key-loading errors name the key's position (0 = current), never its value.
