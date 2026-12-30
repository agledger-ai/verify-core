# @agledger/verify-core

The shared offline verification core for AGLedger audit chains. Decodes
canonical **COSE_Sign1** envelopes (RFC 9052, tag 18) over in-toto v1
Statement payloads, walks the per-record hash chain, and verifies the
signature over each `Sig_structure` under the algorithm the verification key
commits to (Ed25519, ES256, ES384 or ML-DSA), with no Server, no database, and no network.

Reads exports and dumps from an AGLedger Server 2.0 or later. For exports from a 1.x Server, use `npm i @agledger/verify-core@1.5.0`, the last release that reads them.

This is the single body of logic that underpins the SDK `/verify` subpath
(`@agledger/sdk/verify`), the [`@agledger/cli`](https://github.com/agledger-ai/cli)
`verify` command, the
[`@agledger/mcp-server`](https://github.com/agledger-ai/mcp-server) `agledger_verify`
tool, and the full-vault [`@agledger/verify`](https://github.com/agledger-ai/verify)
auditor package. Each of those
consumes this core rather than carrying its own copy, so a chain that passes in
one surface passes identically in all of them.

One dependency: [`cborg`](https://www.npmjs.com/package/cborg), for COSE_Sign1
CBOR decoding.

## Install

```bash
npm install @agledger/verify-core
```

Node.js 24.6.0 or newer, the first release that computes ML-DSA, the Server's
default signing algorithm. `runtimeBelowFloor()` reports an older runtime, and a
result reached on one carries `runtime` (show `belowFloorNotice(result.runtime)`
first, and verify again on a current Node.js before acting on the verdict). If you want a ready-made verifier rather than a library, use
[`@agledger/verify`](https://github.com/agledger-ai/verify) for a full-vault dump
or the `verify` command in [`@agledger/cli`](https://github.com/agledger-ai/cli)
for a single record export.

## Usage

```ts
import { verifyAuditExport } from '@agledger/verify-core';

const result = verifyAuditExport(exportDocument, {
  // The SPKI digest of a vault key you took out of band (see "Anchoring keys").
  trustAnchors: ['sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e'],
});

if (result.verdict === 'failed') {
  console.error(`Broken at position ${result.brokenAt?.position}: ${result.brokenAt?.code}`);
  process.exit(1);
}
console.log(result.verdict); // 'trusted', 'unanchored' when nothing pinned backs the pass, or 'unverifiable'
// { valid: true, verdict, verifiedEntries, totalEntries, keyTrust, keyProvenance: { supplied, embedded }, ... }
```

Read `verdict` rather than `valid`: a valid result with no `trustAnchors` is
`unanchored`, which is not a trusted verdict. The four verdicts:

- `trusted`: every check passed, and the walk from your `trustAnchors`
  anchored the keys the signatures verified under.
- `unanchored`: every check passed, but nothing you pinned backs it (see
  "Anchoring keys"). Also a pinned result that fails only because the pin was
  not met, or only because the pin predates the move to ML-DSA.
- `unverifiable`: `valid` is false, this host refused to compute signatures
  under an algorithm this build supports, and the result would be valid if
  the checks this host refused had verified. Under a pin this host can
  compute, a key is trusted only through signatures this host computed.
  The signatures this host refused were not verified, so this is not a
  verified result (see "Verifying on a FIPS-locked host").
- `failed`: anything else that failed. A real failure anywhere (a hash
  mismatch, a signature that was checked and did not verify, a key-statement
  finding, a count that does not hold) is `failed`, whatever else is
  uncomputed beside it.

`verifyAuditExport` throws `TypeError` for an option it does not read, so a
misspelt option, or the old name `requireOutOfBandKeys` (the option is `requireSuppliedKeys`),
cannot turn a check off without a word.

## What it verifies

- **`chainPosition` monotonicity**: gap-free, in order.
- **`payload_hash` = sha256(cose_sign1)**: the visible row hash binds the
  signed envelope bytes.
- **`previous_hash` linkage**: each entry chains to its predecessor.
- **Signed chain-claim cross-check**: the chain position and linkage claimed in
  the COSE protected header match the row columns.
- **Envelope signature**: over the reconstructed `Sig_structure`, against the
  matched verification key, under the algorithm its SPKI commits to (Ed25519,
  ES256, ES384, or ML-DSA-44, -65 or -87; anything else fails closed as
  `CHAIN_UNSUPPORTED_ALGORITHM`).
- **Signed-kid binding**: the row's `signingKeyId` names the key the protected
  header signed. An entry that names a key but carries an all-zero signature
  fails `CHAIN_SIGNATURE_INVALID`.
- **Unsigned entries**: an entry with no `signingKeyId` fails
  `CHAIN_ENTRY_UNSIGNED` when it follows a signed entry in its chain, or when
  it was written at or after the earliest `activatedAt` in the key set
  (export `signingKeyWindows` and your own keys, retired keys included). With
  `trustAnchors`, the activations an anchored key's statements sign count as
  well, so an export stripped of its unsigned `signingKeyWindows` is still
  held to them.
  Earlier unsigned entries, written before the install had a key, count as
  `signatureCoverage.skipped` rather than a break.
- **Payload binding**: each entry's human-readable `payload` still matches the
  predicate inside the signed bytes, so a rewritten view of the record fails
  `CHAIN_PAYLOAD_BINDING_MISMATCH`.
- **OIDC actor**: the row's `actorOidcIss` / `actorOidcSub` match the identity
  signed in `predicate.on_behalf_of`.
- **Actor attribution**: the row's `actorId`, `actorRole` and `actorOwnerId`,
  the attribution an export's own guide tells an auditor to rely on, match the
  actor claim signed in the protected header, so an export re-attributed to
  another actor fails `CHAIN_ACTOR_ATTRIBUTION_MISMATCH`.
- **Key anchoring**, with `trustAnchors`: each entry's key is linked by signed
  key statements to a key you pinned, or the entry fails
  `CHAIN_SIGNING_KEY_UNANCHORED` (below).
- **Key validity windows**: each entry was written inside its signing key's
  activation window. With `trustAnchors`, the window is the one the key
  statements sign.
- **Agent signatures**, when you supply the agent's cert key (below).
- **Inlined evidence**, on an export taken with `?evidence=true`: each
  completion's evidence body and each dispute's filed payload hashes (SHA-256
  over its RFC 8785 form) to the `payload.evidenceHash` or `payload.payloadHash`
  its entry signs, or the entry fails `CHAIN_EVIDENCE_BINDING_MISMATCH`.
  `result.evidenceBinding` counts them. An encrypted-mode completion signs a
  hash over a cleartext the export does not carry, so its ciphertext is counted
  as `clientHashed`, not re-bound.
- **The chain's length**, against the two counts the export states: fewer
  entries than `exportMetadata.expectedEntries` (the position of the record's
  latest checkpoint) fails `CHECKPOINT_ROW_MISSING`, and fewer than
  `exportMetadata.totalEntries` (what the Server wrote) fails
  `CHAIN_POSITION_GAP`. `result.entryCount` reports both, each null when the
  export does not state it. Those counts sit in unsigned metadata, which
  whoever cut the chain can also edit, so pass the count you obtained out of
  band as `expectedEntryCount`: an export carrying a different number of
  entries fails `CHAIN_POSITION_GAP`. `optionalChecks.entry_count` is
  `applied` when any count was held and `skipped_no_input` when none was.
- **The checkpoint**, when `exportMetadata.checkpointEvidence` embeds one
  (Server 4.0.0 or later):
  the entry at its position must exist (else `CHECKPOINT_ROW_MISSING`) and
  carry its tip hash (else `CHECKPOINT_HASH_MISMATCH`); its signed claim must
  be a vault checkpoint naming that position (as `count` and as `range` 1 to
  the position), tip, record and key (else `CHECKPOINT_CLAIM_MISMATCH`);
  and its signature must verify under a key resolved and anchored the same way
  as the entries' keys, with the `iat` it signs inside that key's window, give
  or take 300 seconds at each edge (`CHECKPOINT_SIGNATURE_INVALID`,
  `CHECKPOINT_KEY_UNANCHORED`, `CHECKPOINT_KEY_NOT_YET_ACTIVE`,
  `CHECKPOINT_KEY_EXPIRED`). Unlike the counts above, the checkpoint is
  signed, so a cut below it shows whatever the metadata says.
  `result.checkpointEvidence` reports its position and state;
  `optionalChecks.checkpoint_evidence` is `skipped_no_input` on an export
  that embeds none.
- **Receipts**, on an export taken with `?receipts=true`: each entry's
  `integrity.receipt` must verify under the key its kid names and prove the
  entry's own `coseSign1` bytes at leaf `chainPosition - 1` of a tree no larger
  than the chain. A Receipt that does not, or one missing from some entries
  only, fails `RECEIPT_INVALID`. `result.receipts` counts them.
- **The coverage the checkpoint block states**: `lastEntryPosition`,
  `coveredThroughPosition`, `coverage`, `uncoveredFromPosition` and
  `uncoveredEntries` in `exportMetadata.checkpointEvidence` must be the values
  the entries and the embedded checkpoint give, or the export fails
  `CHECKPOINT_COVERAGE_MISMATCH`; a `lastEntryPosition` above the last entry
  carried fails `CHAIN_POSITION_GAP`. `result.checkpointCoverage` lists the
  fields held.
- **Acknowledgements of lost history** (`checkpointEvidence.acknowledgedRewinds`):
  see [The anchor bucket](#the-anchor-bucket).
- **Anchor documents**, when you pass `anchorDocuments`: see
  [The anchor bucket](#the-anchor-bucket).
- **Compliance attestations**: a `COMPLIANCE_ATTESTATION` or
  `AI_IMPACT_ASSESSMENT` entry that signs `contentHash` or `attestedAt` must
  sign them in the Server's forms (`sha256:` and 64 lowercase hex characters;
  an RFC 3339 instant), or fails `CONTENT_BINDING_MALFORMED`. Pass the
  responses of `GET /v1/records/{id}/compliance-records/{complianceRecordId}`
  as `complianceRecords` (one, an array, or the list body `{ data: [...] }`)
  and each is bound by its `id` to the entry that names it: its `attestation`
  must hash, as SHA-256 over its RFC 8785 form, to the signed `contentHash`
  (else `CONTENT_HASH_MISMATCH`), and its `recordId`, `recordType`,
  `attestedBy` and `attestedAt` must be the signed values (else
  `CONTENT_FIELD_DRIFT`). A supplied record of this record that no entry names
  fails `CONTENT_ROW_UNSIGNED`; one of another record is listed in
  `result.attestations.otherRecords`. `optionalChecks.attestation_bodies` says
  whether a body was held. Each entry's `serverContentBinding` in
  `result.attestations.entries` is the export's `integrity.contentBinding`:
  the Server's own answer, unsigned, reported beside the verdict and kept out
  of it.
- **Batched entries**, on an export from a Server on the batched signing
  cadence: an entry with the batch marker in its protected header is verified
  through `integrity.batch` and the head it names in
  `exportMetadata.batchHeads` (see [Batched signing](#batched-signing)).
- **The record id**: `result.recordId` is the id the entries sign, never the
  unsigned `exportMetadata.recordId`. A metadata id that disagrees with what
  the entries sign, or entries that name different records, fails
  `CHAIN_PAYLOAD_BINDING_MISMATCH`.
- **The format**: an export that does not state `exportFormatVersion` and
  `canonicalization`, or states others than this verifier reads, fails
  `UNSUPPORTED_FORMAT`.

The payload, OIDC, attribution and key-window checks run when the export
carries their inputs, which every current Server does. Once one entry carries
its `payload` and `entryType`, or you pass `federationKeys`, an entry without
them fails `CHAIN_PAYLOAD_BINDING_MISMATCH` and the check reads `not_checked`,
so deleting them cannot switch a check off. The result's `optionalChecks` says
which ran, so "not checked" never reads as "passed".

### SCITT receipts

`verifyAuditExport` verifies the Receipts an export carries. To verify one on
its own (from SCRAPI, say), call
`verifyReceipt(receiptBytes, signedStatementBytes, transparencyServicePublicKeyBase64)`,
which returns `'ok'` or the reason it failed.

## Batched signing

A Server can sign chain entries in batches (`vaultSigningCadence: "batched"`
on `/v1/conformance`). A batched record-chain or schema-chain entry carries
protected-header label `-65541` with value 1 and an empty signature. The marker
is inside the protected header, so the entry's `payloadHash` covers it. A
signed batch head then covers the entry: one COSE_Sign1 under a vault key over
an RFC 9162 Merkle root. The platform-ops chain is always signed per entry.

`verifyAuditExport` verifies a batched entry in three steps:

1. **The entry.** Its key is resolved, anchored and held to its window as for
   any entry, its header `alg` must be one that key signs under, and its
   signature must be empty. A marked entry that carries a signature, and an
   unmarked entry with an empty one, fail `CHAIN_SIGNATURE_INVALID`.
2. **The proof.** `integrity.batch` (`batchId`, `leafIndex`, `treeSize`,
   `auditPath`) must reach the head's signed root from the entry's own leaf:
   56 bytes holding the record id, the chain position and the entry's
   `payloadHash`. A proof that does not is `BATCH_LEAF_MISMATCH`.
3. **The head.** The entry in `exportMetadata.batchHeads` with that id must be
   a batch head for that id, signed by a key that is anchored and inside its
   window at the head's `createdAt`. The head's key can differ from the
   entry's. Anything else is `BATCH_HEAD_INVALID`.

An entry signed this way counts in `signatureCoverage.signed` and in
`signatureCoverage.batched`.

A batched entry with no proof is one no head covers yet. The Server gives an
entry 300 seconds to be covered, so the verifier reads one written within 300
seconds before `exportMetadata.exportDate` as `pending`: the result stays
valid, the entry counts in `signatureCoverage.pending` and not as signed, and
a result with no signed entry is not a trusted verdict. An entry with no proof
that is older than that, or an export that does not say when it was cut, fails
`BATCH_UNATTESTED`. Export the record again to get the proof.

To check a head or a proof yourself:

```ts
import { buildBatchHeadRegistry, checkBatchProof } from '@agledger/verify-core';

// `keys` is a KeyRegistry (buildKeyRegistry, then applyKeyTrust when you pin).
const heads = buildBatchHeadRegistry(exportDocument.exportMetadata.batchHeads ?? [], keys);
const head = heads.get(proof.batchId.toLowerCase());
if (head?.state === 'ok') {
  // null when the proof reaches the signed root, else what is wrong with it.
  const wrong = checkBatchProof(recordId, chainPosition, payloadHash, proof, head);
}
```

## History seal

A Server that moves to ML-DSA keeps the records its Ed25519, ES256 or ES384
keys signed. When it retires such a key from a process that signs with ML-DSA,
it writes one history seal: an ML-DSA signature over an RFC 9162 Merkle root
with one leaf per chain, each leaf that chain's tip at the retirement. The
retirement waits out every write under the retired key first. The closure that
retires the key names the seal (`history: { seal, root, treeSize }`), and the
seal names the closure, both signed by one key.

An export carries every seal in `exportMetadata.historySeals`, each with the
record chain's inclusion proof. On a verification whose `trustAnchors` reach an
ML-DSA key, `verifyAuditExport` holds every entry a classical key signed to the
seal that covers that key:

- the seal verifies under an anchored ML-DSA key inside its window, and it and
  the closure name each other (`HISTORY_SEAL_INVALID` otherwise);
- the chain's proof reaches the signed root, and the entry at the sealed
  position is the one the leaf names (`HISTORY_SEAL_INVALID`);
- the entry sits at or below the sealed position (`HISTORY_SEAL_EXCEEDED`);
- the seal has a leaf for the chain (`HISTORY_SEAL_MISSING_CHAIN`).

So the ML-DSA-signed root, through the hash chain below the sealed tip, is what
vouches for those entries. A chain rewritten and re-signed under the classical
key no longer matches the leaf.

The seal that covers a key is its own. A key retired before any seal was
written is held to the first seal written after its retirement, since every
seal covers every chain's tip.

```ts
import { verifyAuditExport } from '@agledger/verify-core';

const result = verifyAuditExport(exportDocument, { trustAnchors: ['sha256:<the ML-DSA key>'] });
result.historySeal; // { sealed: 12, unsealed: 0, unsealedKeys: [] }
result.optionalChecks.history_seal; // 'applied'
```

**Unsealed keys.** A classical key that no seal covers (it is still signing
between the succession and its retirement, or the export carries no seal for
it) leaves its entries valid and resting on their classical signatures alone.
Such a result reads `unanchored`, never `trusted`, and
`historySeal.unsealedKeys` names each key and what seals it: retire the key on
the Server and take the export again.

**Which pin.** An ML-DSA key is reached only through an ML-DSA signature. A
succession from a classical key to an ML-DSA key is signed by both; the walk
takes the ML-DSA key's half, which leads back to the classical key, and gives
the classical key's half no power to admit the ML-DSA key. Pin the ML-DSA key:
from it the walk reaches every key before it, except past a key retired with
`force`, which voids every edge out of that key. Where the history holds a
forced retirement, pin the key it retired as well, once you have confirmed
it with the Server's operator.

**A pin held since before the upgrade.** A walk pinned to a classical key
stops at the handover: the ML-DSA key, what it signed and the retirement it
signed for the old key are not anchored, and those read as failures
(`CHAIN_SIGNING_KEY_UNANCHORED`, `KEY_CLOSURE_INVALID`). When the same input
verifies with the handed-over key pinned as well, nothing else is wrong, and
the result says so: `verdict` is `unanchored`, `valid` stays false,
`keyTrust.successorPins` lists the keys to pin, and
`pinPredatesDetail(result.keyTrust.successorPins)` is the sentence to show.
Confirm the current pin with the Server's operator before using it; the keys
named come from the artifact. Anything else wrong beside the stale pin still
reads `failed`.

A Server that signs with ES384 throughout (a FIPS host) writes no seal, and a
verification that reaches no ML-DSA key is held to none.

`planHistorySeals`, `judgeHistorySeal` and `resolveHistorySealLeaf` are
exported for a verifier that reads seals from another artifact, with
`historySeals` and `historySealProofs` as the matching `verifyChain` options.

## Anchoring keys

A vault key the Server publishes comes from its database, and anything with
write access to that database can add a key row and entries signed with it.
What it cannot add, unless it also holds the private half of a key you trust,
is a **key statement**: a COSE_Sign1 signed by a key the
Server already trusted (and, for a new key, by the new key too). Pass the SPKI
digest of a vault key you hold or took out of band as `trustAnchors`, and the
verifier walks the statements from it:

- the installer prints the digest of the first vault key, and the Server's
  `signing-key-digest.js` derives one from any key you hold;
- the export's `exportMetadata.anchoredFrom` names the Server's own key, and
  the result reports whether it is one of your anchors
  (`keyTrust.anchoredFromPinned`), but it is the export's word and never
  counts as an anchor itself.

An entry signed by a key the walk does not anchor fails
`CHAIN_SIGNING_KEY_UNANCHORED`, and each anchored key is held to the window its
statements sign. `keyTrust.status` says whether a pass can be trusted:

- `walked`: at least one entry verified under a key your anchors reach. The
  only status a passing result is trusted on.
- `no_anchor`: no `trustAnchors` (an empty array is the same as none), so
  `optionalChecks.key_anchoring` is `skipped_no_input` and the verdict rests on
  keys nobody pinned: a key written into the database alone would pass.
- `no_anchored_signature`: the walk ran, but no entry verified under a key it
  anchors, so `optionalChecks.key_anchoring` is `not_checked`. An export of
  entries written before the install began signing passes under any pin, and
  says nothing about the pin.

A pass on `no_anchor` or `no_anchored_signature` is not a trusted verdict; the
`detail` says so, and `verdict` (and every AGLedger surface) reports it as
`unanchored`. So is a pinned result that fails only because the pin reaches no
key in the export at all, as with an export checked against another Server's
pin: `valid` is false, but the same export verified without the pin passes,
so nothing in it was tampered with, and the verdict says the pin was not met
rather than `failed`. Once the pin anchors any key, an entry under a key it
does not reach is a substitution and the verdict is `failed`.
`distrustedKeys` without `trustAnchors` throws `TypeError`, since
nothing would apply them, and so does a pinned key distrusted with no instant,
which the Server refuses to start with. A pin beside a dated entry
(`sha256:<hex>@<instant>`) is how a leaked key's history stays verifiable: the
pin vouches for what the key stored before the instant, and the entry
withdraws what it stored from then on.

```ts
import { verifyAuditExport } from '@agledger/verify-core';

const result = verifyAuditExport(exportDocument, {
  trustAnchors: ['sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e'],
  // The operator's VAULT_DISTRUSTED_KEYS, when a key leaked: what it signed
  // from the instant on (or, with none, from its retirement) counts for nothing.
  distrustedKeys: [],
});

const { status, anchoredKeyIds, unanchoredKeyIds, findings } = result.keyTrust;
console.log(status, anchoredKeyIds, unanchoredKeyIds);
for (const f of findings) console.log(f.code, f.keyId, f.detail);
```

The statements the export carries (`exportMetadata.signingKeyStatements`) are
walked, together with any `statements` on keys you supply from
`GET /v1/verification-keys`. Findings about the statements themselves make the
result invalid, at position 0:

- `KEY_STATEMENT_INVALID`: a statement that does not verify, disagrees with
  what it is filed under, touches no anchored key, was signed by a key after
  its closure or after the key was already admitted, or admits a trusted key
  under an endorser the walk does not trust (the Server publishes the
  admission and not its endorser);
- `KEY_CLOSURE_INVALID`: a retired key with no closure that counts for it, or
  a closure by a key the walk does not anchor, by a key after its own
  retirement, dated before its subject was activated, dated after the time it
  was stored, or signed by a key the walk reaches but does not anchor and
  closing a published key (the Server publishes the closure and not its
  signer, so no walk over what it publishes can verify it);
- `CHAIN_KEY_WINDOW_DRIFT`: a listed window or status that differs from the
  signed value (compared at millisecond precision).

A key the Server's `VAULT_DISTRUSTED_KEYS` names is listed with
`distrustedFrom`, the instant its entry gives (in an export's
`signingKeyWindows` and on `/v1/verification-keys`), and where that instant is
earlier than the retirement the key's closures sign, the listed `retiredAt` is
that instant. A walk not given the same entry still fails on that window, but
the finding names the entry the listing says the Server applied
(`distrustedKeys sha256:<hex>@<distrustedFrom>`) rather than reading as a
rewritten column, and says so when the entry it was given carries another
instant; an entry at an earlier instant, which fails nothing on the window,
is said in `keyTrust.notes`. `distrustedFrom` is the source's unsigned word
and only changes that wording: it never ends, opens or widens a window and
never clears a finding. Confirm the instant with the Server's operator before
giving that `distrustedKeys` entry: off a dump an entry also voids every
admission the key signed, so a key it admitted that nothing else reaches is
no longer trusted and its window no longer graded.

Statements are walked in the order the Server's database stored them,
`createdAt` then the row `id`, never by an instant a statement signs. A dump
carries that order (`created_at`), and so does every key document a Server 2.0
or later serves: each statement in an export's `signingKeyStatements`,
`/v1/verification-keys` and `/.well-known/agledger-vault-keys.json` carries
its row `id` and `createdAt` at microsecond precision, and `keyTrust.order`
reads `written`. A `createdAt` that is not strict RFC 3339 (a `T`, an offset
or `Z`, a real calendar date) places nothing, and its statement is
`KEY_STATEMENT_INVALID`. Such a document lists under a trusted key its
admission, every later admission it signed, and the closures that count for
it, so a walk over it dates each window and cuts each edge back as the Server
does. Where it cannot (a later succession whose endorser the document does not
carry, or a closure by a key it does not list), the walk grades the window
more loosely than the listed one, and the listed `activatedAt` or `retiredAt`
reads as `CHAIN_KEY_WINDOW_DRIFT` (a listed retirement no closure it could
verify signs is `KEY_CLOSURE_INVALID`). A statement the export and a supplied
key both carry is one row, however its `id` and `createdAt` are spelled.

A document from a Server that published neither field is still read, and
`keyTrust.order` reads `signed`: statements are ordered by the instant each
one signs, with a closure after any admission that signs the same instant. For
a document the Server served, the two orders agree. If the export and a
supplied key document disagree (one carries write times and the other does
not), a statement the older one alone carries makes the whole walk fall back
to the signed order.

`createdAt` is not signed: whoever holds an export or a key document can edit
it, as they can reorder the document, with nothing offline to tell. So a
document's write order is never held against `distrustedKeys`. On any
statement from an export or a supplied key document, in either order, an edge
out of a distrusted key never admits a key or keeps one reachable, whatever
time it carries. Such a statement still counts for everything that can only
narrow trust: it dates its subject's window, cuts the subject's edge back as a
later admission, and a closure the key signed still ends a window. Where the
document dates it before the cutoff, so the Server would count it, it is no
finding: it is listed in `keyTrust.notes`, which never fails a verdict, and an
honest rotation away from the key passes when you pin its successor. Pinned
only on the distrusted key, its successor is not anchored. This is narrower
than the Server, which holds the key to the time its statements were really
stored, and never wider. Only
a dump walk holds a distrusted key's statements to their `created_at`, as the
Server does, and that adds assurance only for a dump you took from the Server
yourself or over a channel you trust; for any other dump it assures no more
than the stored times its holder chose.

An entry's `createdAt` is not signed either, so the holder of a leaked
distrusted key can still sign entries dated before its cutoff, and no offline
verifier can tell those from the history the key wrote inside its legitimate
window.

Without `distrustedKeys`, a key retired without `force` whose private half
later leaks can still admit a key on any walk: with a statement it dates
before its retirement under the signed order, or with an edited `createdAt`
under the write order. A forced retirement voids every edge out of its key
under either order. When a retired key may have leaked, retire it with
`force` or list it in `distrustedKeys`.

### Walking a dump or a key document

`@agledger/verify` walks a full-vault dump with the same functions:

```ts
import { readFileSync } from 'node:fs';
import { applyKeyTrust, buildKeyRegistry, computeKeyTrust, keyStatementFromDumpRow, trustKeyFromDumpRow } from '@agledger/verify-core';
import type { DumpKeyStatementRow, DumpSigningKeyRow } from '@agledger/verify-core';

const rows = <T,>(file: string): T[] =>
  readFileSync(file, 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as T);
const keys = rows<DumpSigningKeyRow>('vault_signing_keys.ndjson');

const trust = computeKeyTrust({
  keys: keys.map(trustKeyFromDumpRow),
  statements: rows<DumpKeyStatementRow>('vault_key_statements.ndjson').map(keyStatementFromDumpRow),
  trustAnchors: ['sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e'],
});
// Marks each key anchored, unanchored or undecided and gives anchored keys
// their signed windows; verifyChain then grades entries against it.
const registry = applyKeyTrust(
  buildKeyRegistry(keys.map((k) => ({ keyId: k.key_id, spkiBase64: k.public_key, source: 'embedded' as const }))),
  trust,
);
console.log([...registry.values()].map((k) => `${k.keyId} ${k.trust}`), trust.findings);
```

A dump verifier reports the walk with `reportKeyTrust(registry, trust, null)`
and, once its chains are walked, settles it with
`settleKeyTrust(report, signedEntries)`, the count of entries whose signature
verified: with none, the status becomes `no_anchored_signature`.
`writtenWhileSigning(rowTime, signingSince)` is the unsigned-row rule for
checkpoints and read-log rows, and fails closed on a row with no readable time
once signing began. `placeInKeyWindow(key, rowTime, 'Checkpoint')` holds a
vault checkpoint, a read-log leaf or a read-log tree head to the signed window
of its key by the rule entries are held to (`inside`, `not-yet-active`,
`expired`, `accounted`, or `unplaceable` when a time cannot be read), and
`distrustAccounts(key, rowTime)` says whether a `distrustedKeys` entry and the
trusted retirement account for it. Verify the signature first: an artifact
that is accounted for is set aside only when its signature verifies under the
key, and a signature that does not verify is reported ahead of a window
finding.

A dump row repeating an earlier row's signed payload counts once, at its
first write: a row copied in the database under a new id and time says
nothing new, as the Server reads it. On a key document a copy stays a second
statement, since its `createdAt` is the holder's word.

On a dump, a `distrustedKeys` key that a key the walk trusts has retired is
bounded by that retirement (its `DistrustSpan` in `trust.distrustSpans`; only a
retirement by a key the walk trusts counts, as in the Server), and
what it signed before then is accounted for rather than failed, as the Server's
scan lists it: a key statement it signed that counts for nothing is listed in
`trust.accounted` (and the report's `accounted`) instead of `findings`, and a
chain entry whose signature verifies under it, outside what the key is
trusted for (the key unanchored, or the entry written at or after its cutoff),
is listed in the `verifyChain` result's `accounted` as
`CHAIN_SIGNED_BY_DISTRUSTED_KEY` (`AccountedEntry`: `code`, `chain`,
`recordId`, `orgId`, `scopeId`, `position`, `keyId`, `detail`) with signature
state `accounted`, and does not fail the chain. A verdict whose only items are
accounted ones passes, and should list them. What the key signed after that
retirement fails as before, and a distrusted key with a registry row that no
trusted key has retired is `KEY_CLOSURE_INVALID` naming the forced retire call
that bounds it. An audit export is never accounted for this way: its write
times are not the Server's word.

`keyStatementsFromVerificationKeys(document)` gives the same inputs from a
`GET /v1/verification-keys` response. A key reached only through a statement
this host cannot compute (Ed25519 history on a FIPS host) is `undecided`, and
entries under it are `CHAIN_UNSUPPORTED_ALGORITHM` rather than unanchored.

## Agent signatures

An agent that authenticates with an ephemeral cert can sign each request body
it sends. The Server checks that signature, then seals it into the chain entry
as `predicate.on_behalf_of.agent_signature`, beside the RFC 7638 thumbprint of
the cert's public key. The envelope signature covers it as the Server wrote it. To
check that the agent itself signed, without taking the Server's word for it,
re-verify the agent signature against the cert's public key.

The export does not carry cert public keys. Supply them as the JWK the agent
sent to `POST /v1/auth/oidc/cert` (the same key is the `cnf.jwk` claim inside
the `certJws` it got back). A cert key is ML-DSA-87 or ML-DSA-65
(`{ kty: 'AKP', alg, pub }`, RFC 9964) or P-384 (`{ kty: 'EC', crv: 'P-384', x, y }`).
A cert a Server before 4.0.0 issued holds an Ed25519 key
(`{ kty: 'OKP', crv: 'Ed25519', x }`), which still verifies:

```ts
import { verifyAuditExport } from '@agledger/verify-core';

// The agent's own publicKeyJwk, as it sent it at cert exchange.
const agentKey = { kty: 'EC', crv: 'P-384', x: 'qc7r...', y: 'Xk2f...' } as const;
const result = verifyAuditExport(exportDocument, { agentKeys: [agentKey] });

console.log(result.optionalChecks.agent_signature); // 'applied'
console.log(result.agentSignatures); // e.g. { present: 6, verified: 6 }
```

`agentKeys` takes each key bare, as above, or as an agent records it,
`{ certId, publicKeyJwk: {...} }`: only `publicKeyJwk` is read. The file
`agledger-verify --agent-keys` reads holds the same entries.

A key is matched to an entry only through the thumbprint that entry signed, so
a key for some other cert is never checked against it and where the key came
from needs no trust. `present` counts entries carrying an agent signature and
`verified` those re-checked and found good; `present > verified` on a valid
result means some were not checked, never that they failed. One that does not
verify fails `CHAIN_AGENT_SIGNATURE_INVALID`. The algorithm is the cert key's
own: a sealed `alg` that names another one fails the same way, and never
chooses how the signature is checked. The check runs only where
`on_behalf_of.validated` is `true`: on a caller-asserted identity the two fields
may be passthrough from an older Server, and the export cannot tell which.

### Messages sealed from a federated peer

A receiving Server seals each peer message it accepts on the chain entry it
writes for it (`payload.wire` on its `FEDERATION_*` entries): the body as the
peer signed it, the peer's registered key, the hub ids, the body hash, the
timestamp, the nonce and the signature. Every sealed message is held to its
body hash and to the entry that carries it (`federation_wire` in
`optionalChecks`, `applied` once one was seen). Pass the peer's federation key,
as its operator gives it, to also re-verify the peer's signature. A federation
key is ML-DSA-87 or ES384, as base64 SPKI DER. A Server before 4.0.0 held an
Ed25519 key, which is taken as base64 SPKI DER or base64 of the raw 32 bytes,
so the messages it sealed still verify:

```ts
import { verifyAuditExport } from '@agledger/verify-core';

const result = verifyAuditExport(exportDocument, { federationKeys: { 'hub-b': 'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...' } });

console.log(result.federationWire); // e.g. { present: 2, verified: 2, failed: 0, afterRetirement: 0 }
```

A peer that changed its federation key signed its earlier messages under the
earlier key. Pass its key history (`GET /.well-known/agledger-federation-keys.json`
on the peer, no auth) beside the key you pinned for it, and every key the
history links to the pin through successions both keys signed is trusted
inside its window:

```ts
import { verifyAuditExport, type FederationKeyHistoryDocument } from '@agledger/verify-core';

const response = await fetch('https://hub-b.example.com/.well-known/agledger-federation-keys.json');
const history = (await response.json()) as FederationKeyHistoryDocument;

const result = verifyAuditExport(exportDocument, {
  federationKeys: [{ hubId: 'hub-b', publicKey: 'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...', history }],
});
```

The windows come from the signed statements, not the document's `keys`
summary. Each message is placed by its sealed `wire.timestamp`, which the peer
signed and the receiver sealed under its own signature, and which comes from
the peer's clock, the same clock its windows are written by. The entry's
`createdAt` is not signed, so it places nothing. The timestamp is the signing
process's clock and the window is the peer's database clock, so each edge
carries an allowance of 300 seconds (`FEDERATION_KEY_WINDOW_SKEW_MS`), as the
Server's own receiver guidance gives it. A message signed under a key more
than that before the key's activation fails. One signed under a key more than
that after the key's retirement fails `CHAIN_FEDERATION_WIRE_INVALID`, since a
retired key signing later is also what a leaked key does. Pass
`allowAfterRetirement: true` for the short gap while a peer's publisher
restarts onto its new key: such a message then verifies and is counted in
`federationWire.afterRetirement`. A key behind a genesis that named it only by digest
(`linked: false`) is not linked to the newer keys; name the hub a second time
with that key once its operator confirms it. The same goes for a key the
history does not list at all, such as the key in use before a change made with
neither predecessor setting: a second entry for the hub pins it, and it is
trusted on its own. A history that is another hub's, carries a statement that
does not verify, or lists none of the keys pinned for its hub throws
`TypeError` before anything is verified. Federation key histories need a Server 2.2 or later on the peer.

The signature's algorithm is the key's. Under ML-DSA-87 or ES384 it is
base64url without padding, at exactly the algorithm's length (4627 bytes, or
the 96-byte `r||s` of ES384 with low S); under an Ed25519 key it is 128 hex
characters. Any other spelling fails, as it does on the Server. A key history
can cross algorithms: each half of a succession is signed in its own key's
form.

A sealed signature that does not verify, a sealed key that is not the one
supplied for that hub, a body that no longer hashes to what was signed, or an
entry that asserts a state the sealed body does not carry fails
`CHAIN_FEDERATION_WIRE_INVALID`. The pieces are exported for a caller that
reads the sealed message itself: `extractFederationWire`,
`checkFederationWire`, `federationSignInput`, `canonicalizeJson` (RFC 8785)
and `normalizeFederationKey`.

The Server's own chain verification also compares each sealed cert against its
live cert record (`cert_missing`, `cert_actor_drift`, `cert_window_drift`,
`cert_expired`). That record is not exported, so those checks have no offline
counterpart; the signed bytes already fix the cert id, thumbprint and expiry an
entry sealed.

### Acknowledgements and counter-signatures

A Server answers a federated message with a signature of its own, and
counter-signs a co-sign request. Both verify offline under that Server's
ML-DSA-87 or ES384 federation key, in the same one spelling a sealed message's
signature takes:

```ts
import { verifyFederationAck, verifyFederationCoSign } from '@agledger/verify-core';

verifyFederationAck({ kind: 'ack', recordId, value: 'FULFILLED', serverTimestamp, serverSignature, signerPublicKey });
verifyFederationCoSign({ claim, counterSignature, signerPublicKey });
// { state: 'ok' } | { state: 'invalid', code: 'FEDERATION_SIGNATURE_INVALID', detail } | { state: 'unsupported', detail }
```

A signature a Server before 4.0.0 made verifies the same way under its Ed25519
key, in 128 hex characters.

An acknowledgement covers
`agledger.federation.ack.v1:<kind>:<recordId>:<value>:<serverTimestamp>`, with
`kind` one of `ack` (a state transition, `value` the state), `signal` (`value`
the recommendation) or `dispute` (`value` the action). A counter-signature
covers `agledger.federation.co-sign.v1:` followed by the RFC 8785 form of the
claim, which holds exactly `recordId`, `outcome`, `recommendation`,
`outcomeHash`, `state`, `performerHubId` and `validUntil`. Each signature
covers its own domain, so one made for a sealed message, or for another
acknowledgement kind, does not verify here.

### A key history that does not hold

In a key history, a statement that does not verify takes no part in the walk:
the keys it alone would link are not trusted, and the rest of the history
stands. `buildFederationKeyRegistry` throws `FederationKeyHistoryError` (a
`TypeError` with `code: 'FEDERATION_KEY_HISTORY_INVALID'`) when no key pinned
for a hub is a key its history admits, which is also what a pin reads when the
statement admitting it does not verify. Trusted keys are listed newest first.

## The anchor bucket

A Server with anchoring on writes each checkpoint to its anchor bucket as a
JSON document at `vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`,
once per position for the life of the install. Read them from the bucket (or a
copy of it) and pass them to `verifyAuditExport` as `anchorDocuments`, each as
`{ source, document, objectKey? }` with `document` the parsed JSON and
`objectKey` the key it was stored under. `compareCheckpointAnchors(documents,
chain, keys, acknowledgements)` runs the same comparison on a chain you hold
some other way.

Only the signed `coseSign1` inside a document is evidence. A document is
compared when that envelope decodes as a vault checkpoint of this chain and
verifies under one of the export's keys, resolved and anchored like the
entries' keys, with its signed `iat` inside the key's window (300 seconds of
skew at each edge). Each compared document reads:

- `agree`: its signed tip is the `payloadHash` of the entry at its position
  (`how: 'same_bytes'` when it carries the very envelope the export embeds).
- `disagree`, which fails the verdict: `ANCHOR_CHAIN_CUT` when its position is
  above the last entry, `ANCHOR_CHAIN_REWRITTEN` when the entry there has
  another `payloadHash`, `ANCHOR_FORK` when two compared documents sign
  different tips for one position.
- `accounted`: a disagreement an acknowledgement of lost history covers. The
  acknowledgement is a RESTORE_EPOCH entry on the platform-ops chain, written
  by `POST /v1/admin/vault/rewind/acknowledge`, that verifies under an anchored
  key inside its window and lists `{ recordId: <chainKey>, lo, hi }` in its
  signed `coveredFindings` with `lo < position <= hi` and `lo` at or below the
  last entry, and that was signed after the anchor. An export lists the ones
  naming its chain in `checkpointEvidence.acknowledgedRewinds`; each is
  verified from its own envelope and its unsigned `coveredRanges` held to the
  signed findings (else `REWIND_ACKNOWLEDGEMENT_INVALID`).
  `result.acknowledgedRewinds.linkChecked` is false: an acknowledgement's link
  in the platform-ops chain is established by a dump of that chain, which
  `@agledger/verify` checks.
- `not_comparable`, with a `reason`, for everything else: a file that is no
  version 2 anchor document, a SCITT tree-head anchor, a checkpoint of another
  chain, one that is unsigned, under an unknown, unanchored or distrusted key,
  whose signature fails, or outside its key's window. These are evidence of
  nothing and leave the verdict as it was. So is an anchor signed after the
  read time (`signed_after_read`), which may cover entries written since the
  export was read, when that read time is yours.

The read time is the one you give as `exportDate` (the instant you read the
export), and otherwise the export's own
`checkpointEvidence.anchorsJudgedThroughIat`, less one second either way.
The export's own is unsigned, and moving it earlier would set aside an anchor
that shows a cut. So an anchor whose checkpoint verifies and signs a position
above the last entry the export holds, set aside on the export's own read
time or with no read time at all, is listed in `result.capped` (reason
`read_time_not_given`) and the verdict reads at best `unanchored`. Give
`exportDate` to judge it: signed before your read time, it fails
`ANCHOR_CHAIN_CUT` unless an acknowledgement accounts for it; signed after,
it is set aside. A read time the export states (`exportMetadata.exportDate`,
`checkpointEvidence.evidenceReadAt`, `anchorsJudgedThroughIat`) earlier than
the signed `iat` of an entry or checkpoint it holds fails
`EXPORT_READ_TIME_INVALID`; an `exportDate` you give that is earlier throws a
`TypeError` naming the entry.

An export lists only the acknowledgements naming its chain. Give others as
`acknowledgements`: record exports (their
`checkpointEvidence.acknowledgedRewinds`), pages of a bulk walk under a
platform key (the RESTORE_EPOCH rows of its platform-ops chain), or
`acknowledgedRewinds` items. Each is verified from its own envelope, only its
signed `coveredFindings` are read, and `result.suppliedAcknowledgements`
reports each. A `GET /v1/admin/vault/rewind` response carries no signed entry
and throws a `TypeError` that says where to get one.

Where more than one failure applies, `brokenAt` names the first in this
order: an acknowledgement that does not verify
(`REWIND_ACKNOWLEDGEMENT_INVALID`), then a fork (`ANCHOR_FORK`), then a cut
or a rewrite. Two documents of one position over different tips are a fork
whichever of them the export agrees with, though either alone may read as a
rewrite.

An anchor whose signature this host refuses to compute (an Ed25519 key on a
FIPS-locked host) reads `not_comparable` with `reason: 'unsupported_algorithm'`
and `ifVerified` naming what it would show, and the result reads
`unverifiable`: such an anchor is evidence neither way. A cut shown by an
anchor this host verified still fails.

Each document's unsigned fields (`recordId`, `chainPosition`, `payloadHash`,
`signingKeyId`) that differ from its signed claim are listed in its
`unsignedDisagreements`. `result.anchors.embeddedCheckpoint` says whether a
supplied document holds the checkpoint the export embeds, beside
`checkpointEvidence.anchor.objectKey`, the Server's hint of where it lies. A
plain sync of the bucket copies the current version of each key; supply every
object version of a key to see a fork.

## Cross-record exports

`verifyAuditExport` reads one record's audit export
(`GET /v1/records/{id}/audit-export`). The two exports that span chains are
read by their own functions, and handing a page of either to
`verifyAuditExport` throws a `TypeError` naming the one to call.
`auditVaultExportKind(doc)` answers `'bulk'`, `'schema-chain'` or `null`.

Both are paged, and the unit they verify is the walk: the pages of one
query, the last with a null `nextCursor`. Give the pages as parsed JSON, as
the text of each page (JSON, or NDJSON with `?format=ndjson`), or as one
NDJSON text holding them all, in any order. Each page from Server 4.0.0
states the cursor it was requested with (`exportMetadata.cursor`: null on the
first page, and page N's `nextCursor` on page N+1), and the functions put
pages that all state it in walk order by it. Pages that state none (a Server
before 4.0.0) are put in walk order by what they hold (a bulk page by its
first entry's id, a schema-chain page by its first entry's position; a page
with no entry after the page whose `nextCursor` it carries). `walk.order`
gives the index of each page as given. The Server ends a page's last line
with no newline, so join page texts with one.

`walk.endsAtNullCursor` is true when the pages end at a null `nextCursor` and
hold together up to it: the first page was requested with no cursor, each
later page with the `nextCursor` of the page before it, no page overlaps
another, and no chain starts above position 1 on a walk with no `from` bound.
`walk.incomplete` names each reason it is false, and such a walk reads at
best `unanchored`. The cursors are unsigned, so they catch a lost or
misordered page file; a page removed with every cursor rewritten to hide it
is caught where something signed names what it held: a chain that starts
above position 1, a gap inside a chain, or a checkpoints listing or anchor
document of a chain the walk holds no entry of (`chainSet`, below). On pages
that state no cursor, only those show a missing page, and `walk.notes`
says so.

```ts
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyBulkExport, verifySchemaChainExport } from '@agledger/verify-core';

// Each page saved as its own file (page-01.json, page-02.json, ... or .ndjson), named in walk order.
const walkIn = (dir: string) => readdirSync(dir).sort().map((f) => readFileSync(join(dir, f), 'utf8'));
const pin = 'sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e';

// Each page dates itself (exportMetadata.exportDate). For pages that carry none,
// add exportDate: '<when the last page was read>' to the options.
const bulk = verifyBulkExport(walkIn('bulk-walk'), { trustAnchors: [pin] });
console.log(bulk.verdict);  // the worst chain's verdict, or null on a walk that holds no entry
console.log(bulk.walk);     // { pages, entries, endsAtNullCursor, incomplete: [...reasons], notes, order }
console.log(bulk.chainSet); // { state: 'pages_only' | 'held_to_listing' | 'undecided', detail, missing, undecided, outside }
console.log(bulk.capped);   // [{ reason, detail }]: why a verdict that would be trusted reads unanchored
console.log(bulk.readTime); // { exportDate, source, chains: [{ chainKey, exportDate, source }], undated, detail }
for (const chain of bulk.chains) {
  // heldTo: the last position verified, held by the page content or a signed checkpoint
  console.log(chain.chainKey, chain.extent, chain.heldTo.position, chain.heldTo.by, chain.result.verdict, chain.sliceReason ?? '');
}

const schema = verifySchemaChainExport(walkIn('schema-walk'), { trustAnchors: [pin] });
console.log(schema.orgId, schema.checkpointKey); // the org the entries sign (null: the Server-wide chain), and the chain id
```

`verifyBulkExport` groups the rows by `recordId`, puts each group in chain
order, and verifies it as `verifyAuditExport` verifies a record export of
those entries: keys and their trust walk, signatures, links, batch proofs,
the payload against the signed predicate (with `on_behalf_of` and
`traceparent`), and the signed record id. The key material of every page is
merged; a key, window, key statement, batch head or entry that differs
between pages fails `EXPORT_PAGE_CONFLICT`. Each chain's `result` is a full
`VerifyExportResult`.

A chain the walk holds from position 1, in a walk that ends at a null
`nextCursor`, is `whole` and gets that verdict. A chain is a `slice` when the
walk holds it from a later position (a `from` filter, or a page missing
before it), when the walk does not end at a null `nextCursor` (`walk.incomplete`
says why: a last page with a `nextCursor`, a held-back page, rows out of
entry-id order, pages that overlap or come from another query), or when the
query's `to` bound ends every chain at an
instant. The walk's cursors carry the bound; a walk of one page carries no
cursor, and its `bulkExport.queryHash` (the hash of the query's filter) is
matched against the filters the page makes possible. `query` reports the
filter the pages establish, and on a walk whose pages establish none every
chain is a slice. A slice's entries and the links between them are
verified, and its verdict reads at best `unanchored`. A missing position
inside a chain fails `CHAIN_POSITION_GAP`. A walk whose `endsAtNullCursor` is
false reads at best `unanchored` whatever holds its chains (`capped`, reason
`walk_not_read_to_end`).

A walk verifies each chain through the last position it holds of it, and
`chains[].heldTo` says what holds the chain there: `page_content`, or
`signed_checkpoint` when a signed checkpoint of that position is given.
Pass pages of `GET /v1/audit-vault/checkpoints` as `checkpoints`: each
checkpoint filed under a chain the walk holds is verified (its claim, key,
signature and key window) and held to the entry at its position, so a
disagreement fails `CHECKPOINT_HASH_MISMATCH`. One signed before the walk's
read time above the last entry of a chain whose tip the walk establishes
fails `CHECKPOINT_ROW_MISSING`. A slice from position 1 whose last position
a checkpoint signs is `whole` through that position. Each listed checkpoint
is reported in `chains[].heldTo.checkpoints` with its `outcome`: `agrees`,
`disagrees` (its envelope fails, or the walk's entries differ from it),
`unchecked` (signed under an algorithm this host cannot compute; the chain
reads `unverifiable`), `not_comparable` (a position the walk does not hold or
cannot judge) or `not_evidence` (unsigned, set aside by `distrustedKeys`, or
not a checkpoint row).

A listed checkpoint or anchor document of a chain the walk holds no entry of
is held to the walk's query, and `chainSet` reports it. A walk under a
platform key (its pages carry `bulkExports`, or it holds the platform-ops
chain) serves every record chain and the platform-ops chain; a walk under an
org admin key serves that org's record chains, which that org admin's listing
names; no walk serves a schema chain (`chainSet.outside`). A `recordId`
filter serves that chain alone. Under a `to` bound, a checkpoint signed more
than 300 seconds before it is inside the query. One inside the query whose
envelope verifies under a trusted key and that was signed before the read
time fails `CHECKPOINT_ROW_MISSING` (a listing row) or `ANCHOR_CHAIN_CUT`
(an anchor, unless an acknowledgement accounts for it), and `chainSet.missing`
names the chain. A checkpoint the pages cannot place inside or outside the
query (another org's chain may be in a platform listing beside an org admin's
walk, an anchor of a chain no org listing names, an `agentId` or `from`
filter on any chain, the platform-ops chain included, a query the pages do
not establish, a checkpoint this host could not
check) leaves `chainSet.state` `undecided` and the verdict at best
`unanchored` (`capped`, reason `chain_set_undecided`).

Anchor documents (`anchorDocuments`) are compared with the chain each
signs, as on a record export, judged through the walk's read time less one
second: the `exportDate` you give, else the latest page read time
(`readTime.exportDate`), which is unsigned; `anchors.judgedThroughSource`
says which. An anchor or listed checkpoint above the last entry the walk
holds of its chain, set aside on the pages' own read time or with no read
time, holds the verdict at best `unanchored` (`capped`, reason
`read_time_not_given`) until you give `exportDate`. A page whose
`exportDate` is earlier than the signed `iat` of an entry it holds fails
`EXPORT_READ_TIME_INVALID`, and an `exportDate` you give that is earlier than
an entry the pages hold throws a `TypeError` naming the entry. On a slice,
an anchor of a position outside the run the walk holds reads
`chain_held_in_part`; two anchors of one position over different tips fail
`ANCHOR_FORK` wherever they sit. The acknowledgements of lost history are
the RESTORE_EPOCH entries of the platform-ops chain, when the walk holds it
whole (a walk under a platform key), those a bulk page carries
(`exportMetadata.acknowledgedRewinds`, Server 4.0.0, served to every caller
for the chains on that page, so an org admin's walk carries its own), and
those you give as `acknowledgements` (as on a record export). Each is
counted once. A page's item is held to its envelope as a record export's
is: its unsigned `coveredRanges` must be its signed `coveredFindings` for the
chains that page holds, or it fails `REWIND_ACKNOWLEDGEMENT_INVALID` and
covers nothing.
`anchors` reports every document's verdict and where the acknowledgements
came from.

Each page states the instant the Server read it, `exportMetadata.exportDate`
(on NDJSON, the metadata line's `exportDate`), taken after its entries and
their batch proofs. A batched entry served with no inclusion proof is judged
against the read time of its own page: written within 300 seconds before it,
the entry is waiting for its batch head and reads `pending`; written
earlier, it fails `BATCH_UNATTESTED`. Pages from a Server before 4.0.0 state
no read time: for those, the `exportDate` option dates them. For batched
entries a page that states its own read time is read at it, and the option
dates only the pages that state none (`walk.notes` says when
every page stated its own). `readTime` reports the latest read time, where
the read times came from (`source`: `pages`, `option`, or `mixed` when pages
were dated from both), the same for each chain (`readTime.chains`), and in
`undated` each batched entry no read time dated, which fails
`BATCH_UNATTESTED`. `expectedEntryCount` holds one chain's length, so
`verifyBulkExport` refuses it.

`verifySchemaChainExport` verifies the schema-registry chain the same way,
filed under `checkpointKey` (the uuid derived from the org id). It also
holds each entry to being a schema-registry entry of that org: no record id,
a SCHEMA_REGISTERED, SCHEMA_IMPORTED or SCHEMA_DIGEST_MISMATCH entry type
whose outcome the entry signs, the schema-event predicate and its subject,
and the `org_id` it signs equal to `chainMetadata.orgId`. Each row's payload
is held to its signed statement: a payload key that is neither one the
statement carries (under the name the predicate reads) nor one the Server
writes unsigned on that entry type fails `CHAIN_PAYLOAD_BINDING_MISMATCH`.
The unsigned ones (`publisherId`, `compatibility`, `registeredBy`,
`importedBy`, and on a SCHEMA_DIGEST_MISMATCH entry `peerDigest`,
`localDigest`, `peerHubId`, `recordId` and `operation`) are listed in
`unsignedProjectionFields` as `payload.<key>`: nothing detects a change to
one. A stated
`checkpointKey` that is not the derived one fails the walk. A walk read from
position 1 to its end is held to the first page's `total`, `expectedEntries`
and `checkpointEvidence`, taken whole from that page. A walk that starts
above position 1 or stops early is a slice. Each page is read at its own
`exportDate`, as on a bulk walk; a page that states none, with no
`exportDate` option, is dated by the latest
`checkpointEvidence.evidenceReadAt` the pages state (`source:
'checkpoint_evidence'`). Anchor documents are judged through the `exportDate`
you give, else the block's `anchorsJudgedThroughIat` when the walk applies
the block, else the pages' read time, with the block's `acknowledgedRewinds`
and those you give.

The Server's own fields (`chainMetadata.hashChainValid` on a bulk page,
`chainIntegrity` and its reason on a schema page) are reported under
`serverStatement` and take no part in the verdict. A walk that holds no entry
has `verdict: null` and `empty: true`: nothing was verified.

## Verifying on a FIPS-locked host

This package has no crypto of its own: it verifies through the host's Node
runtime. An active OpenSSL FIPS provider carries no EdDSA, so **an Ed25519
chain cannot be verified on a FIPS-locked host**. ES256 and ES384 chains can.
A refusal names the algorithm the host refused, and a cause only when one is
known (an active FIPS provider for Ed25519 or ML-DSA, a Node.js older than
24.6.0 for ML-DSA).

That is reported as `CHAIN_UNSUPPORTED_ALGORITHM`, never as a signature
failure. The two are kept apart because "I could not check this" and "I
checked this and it failed" lead to opposite conclusions, and only one of them
is grounds for a tamper investigation.

When this host refused signature checks under an algorithm this build
supports, the verifier runs the same input again with the same options, as
though those checks had verified. If that run is valid, the `verdict` is
`unverifiable`. Nothing else is assumed in that run: a key of a type this
build cannot compute still cannot be computed, a signature that was checked
and did not verify still fails, and hash, link and count checks run as they
are, so any of those makes the verdict `failed`. `valid` stays false, because
an unverified chain is not a verified one, and every failure is still listed
in `entries`.

What that run assumes depends on the pin:

- **A trust anchor this host computes** (one of `trustAnchors` is the digest
  of a key in the export whose algorithm this host computes): under a pin
  this host can compute, a key is trusted only through signatures this host
  computed. The run assumes only the refused signatures over data (entries,
  batch heads, checkpoints, receipts, agent signatures, peer messages, history
  seals); nothing is assumed about a key statement's refused half. A
  succession with one half this host refused carries exactly the edge whose
  own half this host computed and found valid, and only out of a key already
  trusted at that point of the walk, once every check that needs no
  computation has passed (an all-zero or wrong-length refused half makes the
  statement invalid). So the pinned ES384 key reaches the Ed25519 key it took
  over from through its own half of their succession, while entries
  re-signed under a key of someone else's, with a forged succession whose
  Ed25519 endorsement this host cannot check, still read `failed`: the edge
  into that key is carried only by the refused half. A refused closure is
  never assumed, and an ML-DSA key is still reached only through an ML-DSA
  signature. `uncomputable.assumed` is `'data'`:
  nothing was found wrong, and only signatures over data were left unchecked.
- **No such anchor** (no `trustAnchors`, or every one that names a key here
  is of an algorithm this host refused, such as the pre-move Ed25519 pin on a
  FIPS-locked host): this host cannot establish any key itself, so the run
  assumes the refused key statements too, and the verdict reads the same for
  an export and a forgery of it. `uncomputable.assumed` is
  `'data-and-key-statements'`, `uncomputable.anchorAlgorithms` names the
  algorithms of the pins given that name a key here, and the sentence says
  only what is true: no signature was verified under an established key,
  and the two ways out are to pin
  the Server's current key of an algorithm this host computes (confirm it
  with the Server's operator) or to verify on a host that computes the
  algorithm. A pin that names no key in the input is such a case too: it
  anchors nothing on any host, so where the input does not pass without it
  on this host but would with the refused checks verified, the verdict is
  `unverifiable` with `uncomputable.pinUnmet: true`, as the same input reads
  with no pin. (An input this host passes without the pin reads `unanchored`,
  as everywhere.)

A finding that follows from a refused check is listed too: pinned on an
Ed25519 key on a FIPS-locked host, the key statements that key signed cannot
be checked, so the walk does not reach the keys after it, and their closures
and entries read `KEY_CLOSURE_INVALID` or `CHAIN_SIGNING_KEY_UNANCHORED`.
`uncomputable.consequences` names those codes on an `unverifiable` result.

Checks that need no computation run before the host is asked whether it
computes the algorithm, so they read the same on every host: a signature of
the wrong length is `CHAIN_SIGNATURE_INVALID`, an all-zero signature is the
unsigned sentinel, and a protected-header `alg` the key cannot produce is
`CHAIN_ALG_MISMATCH`. They run on an entry whose key this host could not
establish too, and so does the key's window: an entry written after its key
retired reads `CHAIN_KEY_EXPIRED` whatever this host can compute. Where this
run finds no failure but could-not-compute ones and the second run fails,
`brokenAt` is the second run's first break, which the refused checks do not
explain.

The verdict is reserved for a refusal the verifier establishes on this host
itself: whether the host computes an algorithm is decided by this build's own
known-answer test, which nothing in the export can change. So on a host that
computes every algorithm this build supports, the second run never starts and
no export reads `unverifiable`. A key of a type this build cannot compute (an
unrecognized key type, or ES512 or ES256K) is something the export alone
asserts, so a result whose checks under one fail reads `failed`, with the
detail on each entry saying to upgrade the verifier.

`result.uncomputable` counts the signature checks that could not be computed
(entries, batch heads, checkpoints, receipts, agent signatures, peer messages,
and key statements) and names the algorithms behind them, each with its cause
(`host`: this build supports it and the runtime refused it; `build`: this
build cannot compute it), on any verdict. On a `failed` result, `brokenAt` is
the first failure that is not one of these, and `uncomputableNote(result.uncomputable)`
gives the line to show beside it. Where the verdict is `unverifiable`,
`brokenAt` is the first check that could not be computed, and
`unverifiableDetail(result.uncomputable)` gives the sentence to show:

```ts
import { unverifiableDetail, verifyAuditExport } from '@agledger/verify-core';

const result = verifyAuditExport(exportDocument);
if (result.verdict === 'unverifiable') {
  // "3 signature checks under Ed25519 could not be computed on this host. ..."
  console.warn(unverifiableDetail(result.uncomputable));
}
```

A Server that moved from Ed25519 to ES384 keeps its Ed25519 history, and a
pin on the ES384 key reaches that history through the succession both keys
signed. On a FIPS-locked host the Ed25519 half of it cannot be checked, so
the Ed25519 key is `undecided` rather than anchored or unanchored, and its
entries are `CHAIN_UNSUPPORTED_ALGORITHM`. Under the ES384 pin, alone or
beside the Ed25519 pin, that history reads `unverifiable` with
`uncomputable.assumed` `'data'`: the ES384 key's own half of the succession
reaches the Ed25519 key, and only that key's entry signatures are assumed.
Under the Ed25519 pin alone, the one an installer before the move printed,
and unpinned, it reads `unverifiable` with every key statement assumed. A key
reached only through another refused half (an earlier Ed25519 key, before
the one the ES384 key succeeded) is not established on this host, and that
history reads `failed`. On a host that computes
Ed25519 the same export reads `trusted` under each of those pins.

To actually verify an Ed25519 chain, re-run on a host without the restriction;
the export and keys are portable and the verification is entirely offline, so
all it needs is a second host.

## Post-quantum signatures (ML-DSA)

A vault key can be an ML-DSA key (NIST FIPS 204): ML-DSA-44, -65 or -87,
published as SPKI, with COSE `alg` -48, -49 or -50. ML-DSA is designed to
resist forgery by a quantum computer; Ed25519, ES256 and ES384 are not.
Signatures are pure ML-DSA with an empty context over the same
`Sig_structure`, and the unsigned sentinel
is all zeros at the parameter set's signature length (2420, 3309 or 4627
bytes). A chain can mix Ed25519, ES256 or ES384 history with ML-DSA history;
each entry verifies under its own key.

ML-DSA needs a Node.js build whose OpenSSL carries it, and a host whose
active provider computes it. On a host that does not, an ML-DSA chain is
`CHAIN_UNSUPPORTED_ALGORITHM`, never a signature failure: the detail says the
active OpenSSL FIPS provider did not compute it when one is active, and to
upgrade Node.js otherwise (Node.js computes ML-DSA from 24.6.0; a release that
loads an ML-DSA key without reporting its type reads the same way). Its verdict follows the rule above, the same way an
Ed25519 chain reads on a FIPS-locked host.

## ES384

A vault key can be an ECDSA P-384 key, the algorithm a Server on a FIPS host
signs with. Its signatures carry COSE `alg` -35 and are ECDSA over SHA-384 as
raw `r||s` (96 bytes). -35 is the only label taken for a P-384 key, on chain
entries and on key statements. An entry written with no key carries the
Server's default sentinel on every host, a FIPS one included: `alg` -50 and
4627 zero bytes. It is read as unsigned by its null `signingKeyId`.

### Asking about an algorithm directly

`CHAIN_UNSUPPORTED_ALGORITHM` covers two causes with different remedies (this
build does not implement the algorithm, versus this host refuses to compute it),
so a consumer writing its own report can ask about either:

```ts
import { algorithmByName, runtimeCanCompute, describeUnsupportedAlgorithm } from '@agledger/verify-core';

// runtimeCanCompute takes a KeyAlgorithm from this build's table, NOT a name
// string. Look one up with algorithmByName ('Ed25519', 'ES256', 'ML-DSA-44',
// 'ML-DSA-65', 'ML-DSA-87', 'ES384', 'ES512', 'ES256K'); it returns null for
// anything else.
const ed25519 = algorithmByName('Ed25519');
if (ed25519 && !runtimeCanCompute(ed25519)) {
  console.warn('This host cannot verify Ed25519 chains.');
}

// Or ask about a specific key, given its SPKI DER base64. Safe to call without
// having established that a gap exists: a key that verifies fine here says so
// rather than asserting a refusal that did not happen.
console.log(describeUnsupportedAlgorithm(spkiBase64));
```

`uncomputableAlgorithm(spkiBase64)` gives the same answer as data: null when
this build and this host can both compute the key, and otherwise its algorithm
and whether the `host` or the `build` is the cause.

`algorithmByName` exists for the case `resolveKeyAlgorithm` cannot serve: a host
that refuses to *load* a key of some algorithm produces no key object to
resolve, which is exactly when the question matters most.

## Supplied keys

`options.publicKeys` accepts these shapes:

- a **`Record<keyId, base64SpkiDer>`** map (compact, keyed by key id), or
- a **`SuppliedKeyEntry[]`** array, the natural shape returned by
  `client.verificationKeys.list().data` and SCITT COSE_KeySet listings, where
  each entry is `{ keyId, publicKey, activatedAt?, retiredAt?, statements? }`
  (`publicKey` is SPKI DER base64), or the `/v1/verification-keys` body as
  served, `{ data: [...] }`, read as its `data`.

Both are normalized at the boundary; anything else throws `TypeError`
(fail-closed: the verifier never silently falls back to embedded keys).

## Org-read log

Every read an org admin makes of another party's record is a leaf of a
per-org RFC 9162 Merkle tree, and the Server signs a tree head over it on a
schedule. Three functions verify what the read-log API serves, offline:

| Function | Input | Establishes |
|---|---|---|
| `verifyOrgReadCheckpoint(checkpoint, options)` | one tree head (`GET /v1/audit/org-reads/checkpoints`, one item of `data`, or the co-sign response) | the tree size and root the Server signed for the org, at the time it signed them, under an anchored key in its window; a witness co-signature under `cosignerKeys` |
| `verifyOrgReadProof(proof, checkpoint, leaf, options)` | the `.../checkpoints/{id}/proof?leaf=` response, its tree head, and the leaf | the tree head, then the audit path from the leaf hash at its index to the signed root |
| `verifyOrgReadLog(entries, checkpoints, options)` | pages of `GET /v1/audit/org-reads` and of `.../checkpoints` | the leaves in order, recomputed into the signed root of every tree head they reach |

```ts
import { readFileSync } from 'node:fs';
import { verifyOrgReadCheckpoint, verifyOrgReadLog, verifyOrgReadProof } from '@agledger/verify-core';
import type { OrgReadCheckpointInput, OrgReadCheckpointsPage, OrgReadEntriesPage, OrgReadEntryInput, OrgReadProofInput, VerifyOrgReadOptions } from '@agledger/verify-core';

const read = <T>(file: string): T => JSON.parse(readFileSync(file, 'utf8')) as T;
const options: VerifyOrgReadOptions = {
  publicKeys: read('verification-keys.json'), // GET /v1/verification-keys, as served
  trustAnchors: ['sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e'],
};

const checkpoint = read<OrgReadCheckpointInput>('checkpoint.json');
const head = verifyOrgReadCheckpoint(checkpoint, options);
console.log(head.verdict, head.checkpoint.treeSize, head.checkpoint.rootHash);

const proof = read<OrgReadProofInput>('proof.json');
const entry = read<OrgReadEntryInput>('entry.json'); // one row of GET /v1/audit/org-reads
console.log(verifyOrgReadProof(proof, checkpoint, entry, options).inclusion); // 'included' or 'failed'

const walk = verifyOrgReadLog(read<OrgReadEntriesPage>('org-reads.json'), read<OrgReadCheckpointsPage>('checkpoints.json'), options);
console.log(walk.verdict, walk.heldTo); // { by: 'signed_checkpoint', treeSize, checkpointId, detail }
```

Each result carries the house verdict (`trusted`, `unanchored`, `unverifiable`,
`failed`), `brokenAt` and `findings` with a canonical code, `keyTrust`,
`uncomputable`, and `runtime` below the Node.js floor, read as on
`verifyAuditExport`.

What each input binds:

- **A tree head** is held to its own envelope. The claim signs the root as
  its subject digest and `chain_tip_hash`, the tree size as its position and
  `count`, `range` 0 to size minus 1, the org as `sub` (equal to `logId`), the
  key id as `kid`, and the time it was signed as `iat`. A served field that
  differs fails `TENANT_CHECKPOINT_CLAIM_MISMATCH`, and so does a
  `checkpointAt` more than 300 seconds before the signed `iat`: the database
  stamps that column when it writes the row, after the Server signed the
  claim at its own clock. The key's window is
  placed at `checkpointAt`. A tree head with no `signingKeyId` written after
  the earliest key activation fails `TENANT_CHECKPOINT_UNSIGNED`; one written
  before it is reported `unsigned` and anchors nothing.
- **A leaf** is a row of the listing or a row of a dump's `org_admin_reads`.
  A listing row carries the leaf hash and no envelope, so its hash is placed
  in the tree and its other columns (record, reader, time, context) are bound
  to nothing signed: `leaf.fieldsBound` and `fieldsBound` say `false`. A dump
  row carries the envelope (`cose_sign1`): its leaf hash is recomputed from
  those bytes (`TENANT_READ_LEAF_HASH_MISMATCH` when it differs from the
  served `leaf_hash`), its signature is verified, and its columns are held to
  its claim (`TENANT_READ_CLAIM_MISMATCH`, `TENANT_READ_OIDC_MISMATCH`). Its
  `read_at` is stamped when the row is written, after the claim was signed
  (seconds after, on a large batch read), so it is held to be no more than 300
  seconds before the signed `iat`, as on a whole dump.
- **A walk** recomputes the root of every tree head whose size the leaves
  reach, from index 0 (`TENANT_CHECKPOINT_ROOT_MISMATCH`). A tree head above
  the last leaf given, or every tree head when the leaves start above 0, is
  verified on its own and reported `leaves: 'not_comparable'`. `heldTo` names
  the largest tree head the leaves were recomputed into, and its `detail`
  names the leaves after it that only the listing holds. Two tree heads of one
  size with different roots fail `TENANT_CHECKPOINT_FORK`; two different rows
  at one index fail `EXPORT_PAGE_CONFLICT`; a missing index fails
  `TENANT_READ_LEAF_INDEX_GAP`.

A witness co-signature (`witnessKeyId`, `witnessSignature`) is stored by the
Server as given and verified here over the tree head's envelope bytes (the
decoded `coseSign1Base64`), under the key `cosignerKeys` gives for its
`witnessKeyId`: `{ [witnessKeyId]: spkiBase64 }` or `[{ keyId, publicKey }]`.
The signature is read as hex or base64; Ed25519, ECDSA (raw `r||s` or DER) and
ML-DSA keys are taken. `checkpoint.cosignature.state` reads `verified`,
`failed`, `no_key` (none given for its id), `not_checked` (this host cannot
compute its algorithm) or `absent`. A failed one is
`TENANT_CHECKPOINT_COSIGNATURE_INVALID`, and so is a missing or unverified one
under `requireCosignature: true`.

The tree's hashes are lowercase hex, and the primitives are exported:

```ts
import { orgReadLeafHash, orgReadMerkleRoot, verifyOrgReadInclusion } from '@agledger/verify-core';

// leaf_hash = hex(sha256(0x00 || cose_sign1)); a tree head's root is the RFC 9162 root over them.
const leaf = orgReadLeafHash(Buffer.from('cose-sign1-bytes'));
const root = orgReadMerkleRoot([leaf]);
// A one-leaf tree has an empty path.
console.log(root === leaf, verifyOrgReadInclusion(leaf, 0, 1, [], root!)); // true true
```

`orgReadDocumentKind(value)` names which of these documents a parsed JSON
value is: `org-read-checkpoint`, `org-read-checkpoints`, `org-read-proof`,
`org-read-entries`, `org-read-entry`, or `null`.

## Permits

A permit is a record whose `criteria` is one proposed action, approved before
the action runs and then redeemed. A Server 4.2.0 or later writes them. Its audit export holds a `RECORD_CREATED`
entry and `PERMIT_APPROVED`, `PERMIT_DENIED`, `PERMIT_REVOKED` and
`PERMIT_REDEEMED` entries, which `verifyAuditExport` verifies like any others.

`verifyPermitEvidence` reads the permit off that export: who asked for which
action, who decided and when, and every use. It verifies the chain with the
options you pass, the same ones `verifyAuditExport` takes, and runs the checks
the Server's `GET /v1/records/{id}/permit-evidence` runs, under the same
names:

```ts
import { verifyPermitEvidence } from '@agledger/verify-core';

const evidence = verifyPermitEvidence(exportDocument, { trustAnchors: ['sha256:<hex>'], expectedEntryCount: 4 });
if (evidence !== null) {
  console.log(evidence.verdict); // 'trusted' | 'unanchored' | 'unverifiable' | 'failed'
  console.log(evidence.overall); // 'consistent' | 'inconsistent' | 'unproven'
  console.log(evidence.status, evidence.decision.actor, evidence.redemptions);
  for (const check of evidence.checks) console.log(check.name, check.outcome, check.detail);
}
```

It returns `null` for an export that is not a permit's.

Report `evidence.verdict` and `evidence.valid` for a permit's export, in place
of the chain's own. The verdict is `failed` when any check fails, including on
a chain whose every signature verifies under the pinned key: a holder of the
vault key can sign a redemption the approval did not cover, and the checks are
what read it. When no check fails it is the chain's verdict, so an unmet pin
reads `unanchored` with `overall: 'unproven'` and `chain_intact` at
`outcome: 'not_established'`, the same as on any export.

A chain cut from its end still verifies entry by entry, so an export that
stops before a revocation reads like an approved permit. `evidence.tail.pinned`
says whether something holds the last entry: an `expectedEntryCount` (the
number of entries the Server reports for the record) that the export meets,
on a chain `chain_intact` passes. A signed checkpoint does not: it shows the
chain was at least that long, and entries written after it can be cut away
under it. `status` is set when `chain_intact` passed and either the tail is
pinned or an entry ended the permit (denied, revoked, expired, or redeemed for
the last time), and is `null` otherwise. `lastEntryStatus` is what the last
entry in the export sets, pinned or not, and is `null` too when `chain_intact`
did not pass: a status is read from entries the chain proves.

| Check | Fails when |
|---|---|
| `chain_intact` | `verifyAuditExport` reads the export `failed`. Reads `not_established` when a pin was not met or this host could not compute a signature. |
| `decider_is_separate` | The approver is the agent that created the permit or the party `requestedBy` names, by agent id (`agentId`, or a `subject` that is the approver's agent id in any letter case) or by an OIDC identity the entries record, or approved with an admin key that names no person. Also when the creation entry names no creator, or the approval no actor, to compare. |
| `action_digest_consistent` | The creation entry's `criteria` do not hash to its `actionDigest`, or a later permit entry names another digest. |
| `redemptions_within_approval` | A redemption has no approval before it, or its envelope signs a time more than 30 seconds past the approval's deadline. |
| `redemption_numbers_complete` | The redemptions are not numbered 1 to n in order, two carry one `requestId`, or there are more than the approval allowed. |
| `no_redemption_after_end` | A redemption or an approval follows the entry that ended the permit: its denial, revocation or expiry, or the redemption that used its last use. |

`notChecked` lists what the export cannot show, such as the record row and the
stored redemption rows, which the Server's own route compares with the chain.

`actionDigest(criteria)` returns the digest the Server puts on a permit:
SHA-256, lowercase hex, over the RFC 8785 canonical form of `criteria`. Compute
it over the action about to be performed and send it to
`POST /v1/records/{id}/redeem`. The digest is taken over what
`JSON.stringify(criteria)` sends, read back from that text: a `Date` hashes as
its ISO string, `NaN` and a hole in an array as `null`, and an `undefined`
member is left out, so the digest is of the body the Server receives. Criteria
JSON cannot send (a `BigInt`, a cycle) throw a `TypeError`.

## Canonical failure taxonomy

Every failure is a canonical SCREAMING_SNAKE `FailureCode`. Importing the
taxonomy from one place keeps every verifier reporting the same code for the
same fault, so an auditor reads `CHAIN_LINK_BROKEN` whether the
chain was checked by the SDK, the CLI, the MCP tool, or `@agledger/verify`.

## Key provenance

The result distinguishes keys **supplied** by the caller from keys **embedded in
the export** under inspection (`keyProvenance`), and `requireSuppliedKeys`
refuses embedded keys. That says where a key came from, not that it is trusted:
a key fetched from the Server comes from its database too. Trust is what
`trustAnchors` establishes.

## License

Proprietary. See [LICENSE](./LICENSE). © AGLedger LLC. All rights reserved.

AGLedger is a trademark of AGLedger LLC. All other trademarks are the property of their respective owners. Patent pending.
