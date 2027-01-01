# Multi-recipient keys

> Status: implemented in the `0.9.0` release. The vault config format
> moves from version 3 to version 4; version 3 is read and upgraded on the next
> key operation. The container, manifest, and index-log formats are unchanged.

## Motivation

A passphrase keyslot requires every holder to type a shared secret. That is a
poor fit for teams and devices: the secret gets copied around, cannot be
revoked per person, and every holder can impersonate every other holder at the
authentication layer. Multi-recipient keys let an existing vault owner grant
access to an X25519 public key without ever learning the recipient's private
key, and revoke that grant individually.

Recipients are **additive**. A vault always keeps at least one password
keyslot; recipients cannot become the only credential. This keeps the
administrative model unambiguous and preserves recovery, rotation, and
keyslot-management paths that require a password.

## Non-goals

- **No recipient-only vaults.** At least one password keyslot always remains.
- **No sender authentication.** A recipient learns that the wrapping was
  produced by someone who knew the master key, not which person.
- **No per-entry access control.** A recipient unwraps the vault master key,
  so they can read and write every entry a password holder can.
- **No forward secrecy.** Rotating or revoking a recipient does not
  retroactively protect data already copied together with an old
  `vault.config`.
- **No hardware-backed key storage.** Private keys are caller-managed bytes.

## Key type

Recipients use X25519 (`x25519-dalek`) with 32-byte private keys and 32-byte
public keys. `RecipientKey` holds the private scalar in zeroizing memory and
never prints it. `RecipientPublicKey` is public metadata.

Human-readable encodings are deliberately distinct, so a private key pasted
where a public key belongs is rejected rather than silently accepted:

```text
public: keres1<64 lowercase hex>
secret: keres-secret1<64 lowercase hex>
```

The config stores raw bytes, not these strings.

## Config version 4

Version 4 adds a `recipients` array next to the existing `slots` array:

```json
{
  "version": 4,
  "slots": [ { "id": "…", "kdf": {…}, "salt": [32], "nonce": [12],
               "wrapped_master_key": [48] } ],
  "recipients": [
    {
      "id": "0123456789abcdef",
      "label": "alice-laptop",
      "public_key": [32],
      "ephemeral_public": [32],
      "nonce": [12],
      "wrapped_master_key": [48]
    }
  ]
}
```

Invariants enforced before any expensive work:

- at least one password keyslot exists;
- slot ids and recipient ids are non-empty and unique across both arrays;
- every binary field has its exact fixed length;
- labels are at most 128 bytes and contain no control characters;
- recipient and ephemeral public keys are valid contributory X25519 points;
  all-zero and other low-order points are rejected at parse time.

Version 3 configs parse with an empty recipient list and are rewritten as
version 4 by the next operation that persists the config. An unknown version
still fails with `UnsupportedVersion`. Inputs are bounded by the existing
1 MiB config cap, so a hostile document cannot force unbounded allocation.

## Wrapping construction

The sender (`add_recipient`, authenticated by a password keyslot) performs:

```text
sk_e  ← 32 random bytes                       (ephemeral private key)
pk_e  = X25519_base(sk_e)
ss    = X25519(sk_e, pk_r)                    reject if non-contributory
kek   = HKDF-SHA256(
            ikm  = ss,
            salt = pk_e ‖ pk_r,
            info = "keres-vault-recipient-v1")
n     ← 96 random bits
ct    = AES-256-GCM-Seal(kek, n, master,
            aad = "keres-vault-recipient-v1/" ‖ id ‖ pk_e ‖ pk_r)
```

`ss` is the raw X25519 shared secret; it is never used directly as an AEAD key.
HKDF extraction binds both public keys, and the GCM AAD binds the slot id and
both public keys. Moving the wrapped bytes to another slot, swapping the
ephemeral key, or replacing the recipient key therefore fails authentication.
All-zero and other low-order points are rejected while parsing the config
(`Error::InvalidVault`) and when parsing a public-key string
(`Error::Operation`). A non-contributory exchange is still rejected at wrap
time and skipped at open time as defense in depth.

Each wrapping uses a fresh ephemeral key, so the random GCM nonce has the same
safety argument as the existing password keyslots: the key is effectively
unique per record.

The recipient opens with:

```text
match pk_r; otherwise skip
ss  = X25519(sk_r, pk_e)                      skip if non-contributory
kek = HKDF-SHA256(ss, pk_e ‖ pk_r, "keres-vault-recipient-v1")
master = AES-256-GCM-Open(kek, n, ct,
             "keres-vault-recipient-v1/" ‖ id ‖ pk_e ‖ pk_r)
```

A wrong private key, a tampered wrapping, or a transplanted slot all produce
`Error::Authentication`, exactly like a wrong password.

## Lifecycle

| Operation | Effect on recipients |
|---|---|
| `add_recipient` | Wraps the current master under a new recipient slot |
| `remove_recipient` | Deletes one wrapper; other credentials untouched |
| `change_password` | Re-wraps one password slot; recipients untouched |
| `rotate` / `erase` | New master; **all** recipients are discarded |
| `recover` | Fresh single-slot config; **all** recipients are discarded |
| `migrate` | Manifest rewrite; password slots and recipients are kept |

`rotate`, `erase`, and `recover` drop recipients because the old wrappings
target a master key that no longer exists. `RotationReport` exposes
`discarded_recipients` so callers can tell users to re-grant access.
`migrate` re-encrypts entries under the same master key and leaves
`vault.config` untouched.

Removing a recipient is **forward-looking revocation**. Anyone who already
copied `vault.config` and the ciphertext still has the master key. To
cryptographically invalidate a departed recipient, remove the slot and then
run `rotate` (or `erase`); re-grant the remaining recipients afterwards.

## Management authorization

`add_recipient` and `remove_recipient` require a password that unlocks the
vault. A recipient key can unlock data operations but cannot change the
credential set, so a stolen recipient key cannot lock out the owner or add
another recipient. `remove_keyslot` keeps its rule that the authorizing
passphrase must belong to a slot that remains.

## Metadata exposure

Public keys, labels, ids, ephemeral keys, nonces, and wrapped-key lengths are
plaintext in `vault.config`, exactly as password keyslot ids already are. They
reveal how many credentials exist and which recipient keys are enrolled.
Labels are user-chosen and must not contain secrets. The private key is never
stored by the library or the CLI inside the vault.

## CLI

```text
keres recipient generate [--out FILE] [--force]
keres recipient add <vault> --public-key keres1… [--label NAME]
keres recipient list <vault>
keres recipient remove <vault> <id>
```

`generate` writes the secret key to `FILE` with owner-only permissions on Unix
or prints it once when no file is given. `add`/`remove` prompt for the
authorizing password. `list` needs no password because the fields are public.
On Unix, a key file that is group- or world-readable is refused with an
instruction to `chmod 600` it.

A global `--recipient-key FILE` flag makes data commands (`list`, `add`,
`extract`, `verify`, …) unlock with the recipient private key instead of
prompting for a password. Commands that change the password, rotate, erase,
migrate, or manage keyslots still require a password and reject the flag.

## Test plan

- deterministic wrap/unwrap for one and many recipients;
- every field of a recipient slot is AAD-bound (id, ephemeral key, public key,
  nonce, wrapped bytes);
- wrong private key, tampered config, transplanted slot, low-order public key;
- v3 config parses and upgrades to v4 on the next write;
- v4 validation rejects empty/duplicate ids, bad lengths, oversized or
  control-character labels, and all-zero or nonzero low-order public keys;
- adding and removing recipients leaves password slots working;
- removing the last password keyslot is refused even with recipients present;
- rotation discards recipients and reports the count; recovery discards them;
- private-key encoding roundtrip and public/secret prefix confusion;
- CLI-level parse tests for the new key encodings.
