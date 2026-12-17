# Cryptography in format v4

This is the cryptographic part of VaultOS's on-disk and sync formats, precise enough to
reimplement. [`v4-vectors.json`](../../crates/vaultos-core/tests/fixtures/v4-vectors.json) gives
known answers for Argon2id, both Account Unlock Keys, the file MAC key with an HMAC over sample
bytes, one sealed box with its associated data, and the Secret Key's encoding;
`crates/vaultos-core/tests/vectors.rs` checks them on every CI run. They do not cover the file's
canonical form, the audit or sync signatures, or the sync index keys. They were reproduced
independently (Python's standard library for HKDF, HMAC
and the Secret Key encoding; OpenSSL's Argon2id and ChaCha20-Poly1305, with HChaCha20 in
Python, for the rest). The code is in `crates/vaultos-core/src/crypto.rs` and `format.rs`
unless named.

## Primitives

| Use | Primitive | Crate |
| --- | --- | --- |
| Password hashing | Argon2id v1.3, 32-byte output | `argon2` |
| Key derivation | HKDF-SHA256, 32-byte output | `hkdf`, `sha2` |
| Encryption | XChaCha20-Poly1305 (192-bit random nonce, 128-bit tag) | `chacha20poly1305` |
| File and index MACs | HMAC-SHA256 | `hmac` |
| Audit and sync signatures | Ed25519 (from a 32-byte seed) | `ed25519-dalek` |
| Passkeys | ECDSA P-256 with SHA-256 (ES256), deterministic nonces (RFC 6979) | `p256` |
| Sync encryption | age (X25519 recipients) | `age` |
| Randomness | the operating system's CSPRNG | `getrandom` (via `rand_core`) |

Comparisons of secrets (MACs, token hashes) are constant time. Key material is held in types
that zero their memory when dropped (`Key32`, `SecretString`, `SecretBytes`).

## Identifiers

The vault id is 16 random bytes written as 32 lowercase hex digits; derivations use the 16
bytes. Project, item, history and attachment ids are 1 to 64 characters of `[A-Za-z0-9_-]`
(random ones are hex), so they never contain NUL.

## Key hierarchy

```text
password ──Argon2id(salt, m, t, p)──▶ PWK (32 bytes)
                                        │
             no Secret Key:  AUK = HKDF(ikm = PWK,       salt = vault id, info = "vaultos/v4/auk/password")
             with Secret Key: AUK = HKDF(ikm = PWK ‖ SK,  salt = vault id, info = "vaultos/v4/auk/password+secret-key")

AUK ──unwraps──▶ VK (vault key, 32 random bytes)
VK  ──unwraps──▶ PK (one 32-byte random key per project)
VK  ──HKDF(ikm = VK, salt = vault id, info = "vaultos/v4/file-mac")──▶ file MAC key
```

- **Argon2id** parameters and the 16-byte random salt are in the file's `kdf` header
  (`{"alg":"argon2id","m":KiB,"t":passes,"p":lanes,"salt":base64}`). New vaults use m = 256 MiB,
  t = 3, p = 4. A header below m = 19 MiB, t = 2, p = 1 (OWASP's minimum) is refused as a
  downgrade, and one above 1 GiB, 16 passes, 16 lanes or four times the default's m × t is
  refused before any work, since the header is read before anything is authenticated.
- **Secret Key** (optional): 16 random bytes, kept out of the vault. Written as `VK1-` and 30
  symbols of Crockford's Base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) in groups of six:
  26 symbols encode the 128-bit value big-endian (the top two bits are zero), then 4 symbols
  are the first 20 bits of SHA-256(`"vaultos/v4/secret-key-check/"` ‖ SK). Parsing accepts any
  case, spaces and dashes, and O for 0 and I or L for 1. The header's `secretKey.id` is the
  first 4 bytes of SHA-256(`"vaultos/v4/secret-key-id/"` ‖ SK) in hex, so a missing or wrong
  key can be named.
- Changing the password (or adding or removing the Secret Key) rewraps VK under a new AUK with
  a new salt; the data keys stay. There is no key escrow or recovery path: without the
  password (and the Secret Key, when used) the vault cannot be opened.

## Boxes

Every encrypted value is a box: `{"n": base64(24-byte nonce), "c": base64(ciphertext ‖ tag)}`
(attachments, which can be large, use the raw form `nonce ‖ ciphertext ‖ tag` in their own
file). Nonces are random; at 192 bits that is safe for any practical number of messages under
one key. The associated data names what the box is and where it belongs:

```text
"vaultos/v4/" ‖ purpose ‖ ( 0x00 ‖ id )*
```

| Box | Key | Purpose and ids |
| --- | --- | --- |
| `vaultKey` (VK, wrapped) | AUK | `vault-key`, vault id |
| Vault metadata (`meta`) | VK | `meta`, vault id |
| History list, history entry | VK | `history`, vault id; `history-entry`, vault id, entry id |
| Audit signing seed | VK | `audit-seed`, vault id |
| A project's key | VK | `project-key`, vault id, project id |
| Project metadata | PK | `project`, vault id, project id |
| Item metadata | PK | `item-meta`, vault id, project id, item id |
| Item secret (value, password, OTP, secret fields) | PK | `item-secret`, vault id, project id, item id |
| Attachment | PK | `attachment`, vault id, project id, item id, attachment id |

So a box copied to another item, project, purpose or vault fails to open. A box's plaintext is
compact JSON, except an attachment's, which is the file's bytes.
Item secrets stay sealed while the vault is unlocked and are opened only when used.

## File MAC

`vault.enc` is JSON with `"v":4` first and `"mac"` last. It is parsed into fixed structures
that refuse unknown fields at every level, boxes included. The MAC is HMAC-SHA256(file MAC key,
`"vaultos/v4/file"` ‖ 0x00 ‖ C), base64, where C is the parsed file written again without `mac`:
compact JSON (no whitespace, `serde_json` escaping) with fields in this order:

```text
v, vaultId, kdf {alg, m, t, p, salt}, secretKey ({id} or null), vaultKey, auditKey, auditSeed,
meta, projects [{id, key, meta, items [{id, rev, meta, secret}]}], history
```

Once a vault uses project environments or linked keys, C includes
`"requiresProjectValuesV1":true` then `"requiresProjectValuesV2":true` immediately
after `v`. The first preview included only V1 and still verifies. The requirement stays
set even if the data persists only in encrypted history. Older v4 readers
reject unknown outer fields. The environment catalog is sealed in project
metadata. Link pointers, source approvals and override IDs are sealed in item
metadata. Override values are inside the item secret box.

Each box is `{"n", "c"}`. VaultOS writes C followed by `,"mac":"…"` before the closing brace.
Because the MAC covers C rather than the bytes read, the same values with other whitespace or
field order still verify. It is verified after VK is unwrapped and before anything else is
read, so a file with its boxes or entries reordered, removed or replaced by older ones (from
the same vault) is refused, and one with fields added does not parse. Replacing the whole file with an older copy is not detected (see
[SECURITY.md](../../SECURITY.md)). A file whose `v` is not 4 is refused before parsing (a newer one with a message to
update VaultOS).

## Audit log

`audit-v4.log` has one JSON entry per line with `seq`, `at`, `actor`, `action`,
`detail`, `prev` and `sig`. The `prev` field is the hex SHA-256 of the previous
line, or 64 zeros for the first. The signature uses Ed25519 over `"vaultos/v4/audit"` ‖ 0x00 ‖ vault id ‖ 0x00 ‖ the
entry's JSON without `sig`. The 32-byte signing seed is random and sealed in the vault
(`auditSeed`); its public key is in the file in the clear (`auditKey`), so the log can be
checked without unlocking. The vault metadata keeps the last entry's sequence and hash, so truncating the log or
rewriting it without the seed is detected when the vault is unlocked.

The writer replaces control characters and limits each field to 1024
characters. For runs, resolutions, injections, imports and some reveals, the
detail can contain two such fields. A typed header precedes the original local evidence, separated
by a JSON-escaped U+001F. Earlier writers stripped that character. The
entire detail is signed. The reader discards the suffix before projecting
metadata. The writer never inserts secret values, but raw commands, paths and
diagnostics can contain sensitive text supplied by a caller.

### Owner activity receipts

The optional format 4 sync stream uses separate files in `audit/`. Its absence
does not invalidate the record manifests. The publisher checks the local chain
and selects only typed names, actions, actors, outcomes, sequence numbers and
timestamps. It never forwards an original line or its free-form detail.

* A batch in sequence order has `group` (device-history root), `device`,
  `vault`, `previous`, `last` and `events`. The two endpoints are
  `{seq,hash}` checkpoints on the original signed log. The audit key signs
  `vaultos/v4/audit-projection/1` followed by NUL and the compact JSON in
  Rust struct order. The signature authenticates the selection of fields.
  Recipients cannot reconstruct or verify the withheld raw lines.
* Serialize `{batch,signature}`, pad with spaces to a 256-byte boundary
  and encrypt with age to the X25519 keys of the owners in the verified
  membership history. No adaptive compression combines attacker-controlled
  names and private metadata. Sizes still leak approximate lengths. Store at
  `audit/DEVICE-FIRST.age` with the first sequence as 16 lowercase hex digits.
* `audit/DEVICE.json` contains `{head,signature}`. The pinned sync Ed25519
  key signs `vaultos/v4/sync-audit-head/1` followed by NUL and canonical JSON
  of `head`. This binds the group, device, vault, audit public key, original
  checkpoint, revision, publication time, sharing setting, latest checkpoint,
  secret manifest counter, any restart or retention boundary and the ordered
  parts. Each part names its first and last sequence, final chain hash,
  SHA-256 ciphertext digest and the device-history prefix naming its audience.
  An explicit signed pause suppresses the warning when later secret manifests
  arrive without a new activity checkpoint.
  A receiver checks the sync signature against the signed device history,
  then checks the enclosed audit signature, sequence and links. It compares
  overlaps and the latest checkpoint with its private receipts. A full window
  of 384 segments may drop only an old prefix. The signed boundary records
  the last expired sequence and its membership history. The receiver checks
  the audience before reporting lost coverage. An owner pins the device-list
  prefix observed when it accepted each window. Newly claimed ranges and
  expiries cannot move behind that prefix. An audit-signed resume event
  identifies a pause. Other unexplained holes are integrity failures.
* A restart binds the old device-wide checkpoint, a verified local starting
  checkpoint and a recording time. The receiver verifies the original local
  sequence and audit signature before mapping each new row to
  `previous.seq + (local.seq - start.seq)`. Received rows never change their
  sequence. The owner retains earlier restart mappings when the window rolls.
  A writer that cannot verify the local log can sign an unavailable status
  without advancing its sequence.
* The signed heartbeat’s `activity` object carries `revision`, the checkpoint
  revision, `latest`, the local sequence before batching, and `failed`.
  The owner compares the local sequence with the signed window after
  reversing any restart mapping. Missing progress after an earlier report,
  a rollback or a failed publication raises an integrity warning. A pending
  tail counts as incomplete. A peer without activity support can still sync.
* Before a fetch, the publisher sets aside uncommitted activity files for
  all devices and restores the committed versions. A leftover segment can
  complete an older
  committed checkpoint only if the signed digest matches and the audience
  is still current. The writer checks the exact header and segment bytes
  against the Git commit before pinning them. When a pin outlives the
  checkout’s copy, the sender can restore those exact ciphertexts from
  the pinned commit and verify their digests before republishing.
* The owner keeps original ciphertext under `activity-segments/SHA256.age`.
  `activity-state.enc` seals the certified heads, ranges, digests and
  verification status with the normal raw XChaCha20-Poly1305 box, using the
  group root as associated data and the sync index key derivation with
  purpose `activity`. It also seals the publisher’s own checkpoint, the Git
  commit, accepted reports and exact acknowledged restart boundaries. The
  MAC-protected sync index records whether the owner expects an archive.
  Rollback detection assumes an intact local archive. It cannot establish
  a tail the receiver never observed or tell whether a compromised writer
  truthfully recorded a new event.

## Tokens and local keys

| What | Form | Stored as |
| --- | --- | --- |
| Session token (owner socket) | 32 random bytes, hex | `daemon.json` (0600) in the data directory, where the socket is too unless that path is too long for one |
| Agent token | 32 random bytes, hex | SHA-256 hex in the sealed vault metadata |
| Browser pairing key | 32 random bytes, hex | SHA-256 hex in the sealed vault metadata, with the extension's origin |
| Leak index key | 32 random bytes | `leak-index.json` (0600), beside 16-byte HMAC-SHA256 tags |
| SSH keys | Unencrypted OpenSSH Ed25519 private key (PEM) | inside an item's sealed secret |
| Passkeys | 32-byte P-256 scalar, base64url; a 16-byte random credential ID | the scalar in a concealed field (`passkey-key`) of the login's sealed secret; the credential ID, relying party and user handle in its metadata |

Token hashes are unsalted because tokens are 256-bit random values; a guess is no easier
against the hash. The leak index key sits beside its tags, so anyone who can read that file
can test guesses for indexed values offline (see [SECURITY.md](../../SECURITY.md)).

A passkey's authenticator data is the SHA-256 of the relying party ID, flags `0x49` when
made (user present, backup eligible, attested credential data) or `0x09` when used, with
user verified (`0x04`) added only after Touch ID for that request, and a counter of 0.
Backed up (`0x10`) is never set. The attested credential data has a zero AAGUID and the
COSE key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`, and the attestation object is
`{"fmt": "none", "attStmt": {}, "authData": …}`, both in CTAP2 canonical CBOR. The owner
writes the client data JSON itself (`type`, `challenge`, `origin`, `crossOrigin: false`), with
the origin of the page's address as the browser reported it. Signatures are DER-encoded, over
the authenticator data followed by the SHA-256 of the client data. A test in
`crates/vaultos-core/tests/passkeys.rs` checks them with `p256`, the browser test checks them
with WebCrypto, and python-fido2's relying party server accepted a registration and an
assertion during development.

## Sync format 4

Each device keeps an age X25519 identity and an Ed25519 seed inside the
sealed vault metadata. Sync signatures use Ed25519 over the UTF-8 context
below, one zero byte and the canonical JSON of the signed object.

| Object | Context |
| --- | --- |
| Device history record | `vaultos/v4/sync-devices/4` |
| Joining device's public request | `vaultos/v4/sync-request/4` |
| Manifest | `vaultos/v4/sync-manifest/4` |
| Heartbeat | `vaultos/v4/sync-heartbeat` |

`devices.json` contains signed records with `previous`, `by` and `change`.
The first predecessor is empty. Each subsequent predecessor is the lowercase
hex SHA-256 of the preceding canonical record, excluding its signature. The
first hash identifies the group. A new group starts with one owner. Each
other record must verify against an owner in the preceding state. A pair
record binds the device id, label, both public keys and role. Later changes
can update the role, remove the device or set a project list. The vault pins
the group and the verified head at enrollment. The local index pins progress.

The pairing code is the first 64 bits of SHA-256 of canonical JSON containing
`group` and `identity` (id, label, signingPublicKey, agePublicKey), displayed
as four hexadecimal groups. A migration code uses the first 64 bits of the
signed initial record's hash. Both require comparison out of band. The
migration verifies the previous trusted identities, preserves format 3
controllers as owners and grants all other devices the agent-server role.
Without controllers only the explicit migrator is an owner. Frozen format 2
and 3 manifest digests keep their respective signature contexts
`vaultos/v4/sync-manifest` and `vaultos/v4/sync-manifest/3`.

Records and deletion markers are age files for the project's recipients.
Manifests sign ciphertext digests, originating pushes, the device history
head, project scopes and observed counters. The tag is SHA-256 of
`project:<id>`. The epoch starts at zero and increases per policy change,
continuing from any format 3 epoch. The `controller` field records the last
author in format 4. Authority comes from the signed history. A pending rotation
pins the old entry for each path. A disjoint transfer also binds prior holders
to their next counters. Before re-encryption, the receiving device verifies
the encrypted reference against the path and the signed project tag, just
as it does on pull. A retired writer's entry needs a signed copy from a
project recipient and a counter within the signed retirement bound.
See [the sync guide](../SYNC.md#limit-a-server-to-one-project).

A format 4 manifest can require the project-values extension by signing
`"syncVersion":"4.2"` with the format 4 context. Readers also accept the
original `"4.1"` preview using the same context. The repository marker and
device history remain at 4. A reader that cannot process the extension must
refuse the signed manifest. Writers propagate the requirement from accepted
manifests. The optional record hash fields are `overrides`, `link`, `shares` and
`environmentCatalog`. They are omitted on ordinary records. Each environment
catalog travels as a separate revisioned record with the reserved item ID
`vaultos-environments-v1`. An alias and its source-side approval travel under
their respective project recipients. In 4.2 the alias carries just the hex
SHA-256 of `vaultos/v4/link`, the source project ID, the source item ID and
a hex-encoded random 16-byte nonce, separated with NUL bytes. The source
approval holds the nonce and exact destination IDs. This permits checking
a match without putting the source IDs in destination metadata.
See [environments and links](../SYNC.md#environments-and-links).

The local `sync-index.json` keys record hashes with HMAC-SHA256 under
HKDF(seed, machine id, `"vaultos/v4/sync-index/hash"`). The MAC over the
canonical unsigned index uses the separate `vaultos/v4/sync-index/mac`
context. The optional `valueBases` table contains device-keyed fingerprints
of the normal component and each override, bound to the whole-record base.
It uses the same box format under the `vaultos/v4/sync-index/project-values`
key with the machine ID as associated data. The override HMAC context is
`vaultos/v4/sync-index/override`. This keeps environment IDs and associations
out of the cleartext index. For a pending device or scope change, the live index authenticates
the Git base and branch, the signed transition and, once prepared, the exact
commit and candidate index MAC. The candidate index takes effect only after
the fetched remote branch contains that commit. The old pins survive a
competing push. Heartbeat addresses are public, signed hints. The single-byte
UDP notification never substitutes for Git verification. See
`crates/vaultos-sync/src/authority.rs`, `pairing.rs`, `scope.rs`,
`control.rs`, `lib.rs` and `nudge.rs`.

## Format v3 (read once, to upgrade)

`v3.rs` reads the 0.2 format only for the explicit upgrade; v4 never writes it. The upgrade
backs up the v3 file, creates new keys (salt, VK, project keys, audit seed) and checks that the
new file decodes to the same records before replacing anything.
