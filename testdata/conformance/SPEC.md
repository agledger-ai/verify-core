# AGLedger verifier conformance corpus

This directory holds known-good and known-tampered fixtures that are real AGLedger Server output,
each paired with the verdict a verifier must reach. Every verifier runs it. The Server's
conformance generator writes all of it, this file included: do not edit a fixture or a manifest by
hand. Each manifest's `provenance` names the Server release that produced it.

Fixtures carry the exact shape the Server serves. Signatures under ML-DSA keys are randomized, so
two generations of the corpus differ in bytes and a runner compares verdicts, never bytes.

## Layout

```
SPEC.md                    this file
manifest-export.json       export vectors
manifest-dump.json         dump vectors
manifest-federation.json   federation vectors
export/<name>.json         one audit export document (GET /v1/records/{id}/audit-export)
export/keys-*.json         key maps a vector's options name
dump/<name>/*.ndjson       one vault dump directory (vault-dump.sh)
federation/<name>.json     one federation document (see below)
manifest-bulk.json         bulk export walks
manifest-schema-chain.json schema-chain export walks
manifest-anchor.json       record exports beside checkpoint anchor documents
manifest-attestation.json  record exports beside compliance records
bulk/<name>/page-NN.*      one walk of GET /v1/audit-vault/export, a file per page (.json or .ndjson)
schema-chain/<name>/page-NN.*   one walk of GET /v1/audit-vault/schema-chain/export
anchor/<name>/export.json  a record export; anchor/<name>/bucket*/vault-anchors/... its anchor documents
attestation/<name>/export.json, compliance-record.json
```

## Manifest

The manifests share one shape. The walk, anchor and attestation kinds add the fields their sections below name.

```jsonc
{
  "description": "...",
  "formatVersion": "2.0",
  "canonicalization": "RFC8949-CDE",
  "generatedAt": "<RFC 3339>",
  "provenance": { "producedBy": "...", "serverVersion": "...", "formatVersion": "2.0" },
  "vectors": [
    {
      "file": "export/valid.json",          // export, federation: a JSON file; every other kind: a directory
      "kind": "export",                      // "export" | "dump" | "federation" | "bulk" | "schema-chain" | "anchor" | "attestation"
      "expect": "pass",                      // "pass" | "fail"
      "failureCode": "CHAIN_HASH_MISMATCH",  // present exactly when expect is "fail"
      "brokenAt": 2,                         // optional: the first failing chain position
      "expectVerdict": "unanchored",         // optional: the verdict to compare (see below)
      "requiresAlgorithms": ["ML-DSA-87"],   // every vector: the signature algorithms it needs
      "options": {                           // optional: what the verifier is given
        "keysFile": "export/keys-oob.json",
        "requireKeyId": "<key id>",
        "requireSuppliedKeys": true,
        "trustAnchors": ["sha256:<64 hex>"]
      },
      "expectSignatureCoverage": { "signed": 3, "unsigned": 0, "skipped": 0 },  // optional
      "note": "what the vector holds and why it reads as it does"
    }
  ]
}
```

## What a runner does

1. Skip a vector whose `requiresAlgorithms` names an algorithm the host cannot compute. Skip
   nothing else. The names are `ML-DSA-87`, `ML-DSA-65`, `ES384`, `Ed25519`, `ES256`.
2. Run the verifier for the vector's kind over `file`, with `options`. A walk vector is read from
   its `pages`, and an anchor or attestation vector from its `export` beside its `anchorDocuments`
   or `complianceRecords`; their sections below say how.
3. `expect: "pass"`: the verifier reports no failure. `expect: "fail"`: its first failure carries
   `failureCode`, at chain position `brokenAt` when the vector gives one. In a dump, the first
   failure is the first chain or read-log failure; a key-statement finding is the failure only
   when there is none, since a broken key statement usually shows again as the chain entries that
   rest on it.
4. `expectVerdict`, when present, equals the verdict the verifier reports. When absent, a pass
   given `trustAnchors` reads `trusted`. It is present on a pass that is not a trusted
   reading: entries under a key of an older algorithm that no history seal covers yet read
   `unanchored`. An entry of the batched cadence still inside its grace is not such a case: it is
   pending, and the verdict stays `trusted`.
5. `expectSignatureCoverage`, when present, equals the counts the verifier reports.

A runner fails loudly when a pass vector fails, a fail vector passes, or a fail vector fails with
another code. A failure code is the verifier's own name for the condition.

## Federation documents

A federation vector is one JSON document with a `subject`.

**`subject: "wire"`**: a peer's signed message as the receiving Server sealed it inside its own
chain entry.

```jsonc
{
  "subject": "wire",
  "entryType": "FEDERATION_STATE_SYNC",   // or FEDERATION_SIGNAL_RECEIVED, FEDERATION_CO_SIGN_RESPONDED
  "recordId": "<uuid>",                   // the entry's record on the receiver
  "payload": { "...": "...", "wire": { /* the sealed message */ } },   // the entry's payload, verbatim
  "keys": [ { "hubId": "<sender hub id>", "publicKey": "<base64 SPKI>", "history": { /* optional key history document */ } } ]
}
```

`payload.wire` holds `scheme`, `senderHubId`, `senderPublicKey`, `recipientHubId`, `method`,
`path`, `bodyHash`, `timestamp`, `nonce`, `signature` and `body`. The check:

- `bodyHash` is the SHA-256, lowercase hex, of the RFC 8785 form of `body`;
- the sign input is `<scheme>:<recipientHubId>:<method>:<path>:<bodyHash>:<timestamp>:<nonce>`;
- `signature` verifies over its UTF-8 bytes under the sender's key from `keys`, whose algorithm is
  read from the key: ML-DSA-87 or ES384 as base64url without padding at the algorithm's exact
  length (ES384 as `r||s` with low S), or Ed25519 as 128 hex characters on a message a Server
  before 4.0.0 sealed;
- the entry's own fields equal the fields of `body` they were projected from: on
  `FEDERATION_STATE_SYNC` the `state` (a dispute leg, `kind: "dispute"`, carries `disputeId` and
  `action` instead), on `FEDERATION_SIGNAL_RECEIVED` the `recommendation`, on
  `FEDERATION_CO_SIGN_RESPONDED` the `recommendation` and the `state`; and the record the body
  names is the entry's `recordId`, or the `recordId` of the entry's `origin` when it carries one.

A pass with an empty `keys` list checks everything but the signature. A failure carries
`CHAIN_FEDERATION_WIRE_INVALID`. The sealed `senderPublicKey` must be the key `keys` supplies for
the hub (or, with a `history`, a key the history links to it); a message under another key fails.
The signature has one accepted spelling: padded base64url, the standard base64 alphabet, and an
ES384 signature with high S are each refused although they carry the same bytes.

**`subject: "key-history"`**: a Server's federation key history as it serves it at
`/.well-known/agledger-federation-keys.json`, read from a pinned key.

```jsonc
{
  "subject": "key-history",
  "keys": [ { "hubId": "<hub id>", "publicKey": "<base64 SPKI, the pin>", "history": { /* the served document */ } } ],
  "expectKeys": [ { "publicKey": "<base64 SPKI>", "activatedAt": "<instant or null>", "retiredAt": "<instant or null>" } ]
}
```

Each statement's `payload` is RFC 8785 JSON; its signatures cover
`agledger.federation.key-statement.v1:<payload>`. A succession is signed by the new key and by its
predecessor, a genesis by the new key alone. A statement signature uses the spelling of its
signer's algorithm: base64url for ML-DSA-87 and ES384, and 128 hex characters for the Ed25519 key a
Server before 4.0.0 held, which signs only its own genesis and the succession that hands over to
its successor. A statement that does not verify takes no part in the walk. On a pass the keys
trusted for the hub are exactly `expectKeys`, newest first, with those windows (`activatedAt` is
null on a first key, `retiredAt` on the newest key). A key a verified succession reaches from the
pin is trusted, so a pin on the older key of a succession trusts the newer key as well, and a key
that rests only on a statement that does not verify is not trusted. A failure carries
`FEDERATION_KEY_HISTORY_INVALID`: the pin is not a key the history admits, or the statement that
admits it does not verify.

**`subject: "ack"`** and **`subject: "co-sign"`**: a signature a Server returns to its peer.

```jsonc
{ "subject": "ack", "kind": "ack", "recordId": "<uuid>", "value": "FULFILLED", "serverTimestamp": "<instant>",
  "serverSignature": "<signature>", "signerPublicKey": "<base64 SPKI>" }

{ "subject": "co-sign", "claim": { /* the co-sign claim */ }, "counterSignature": "<signature>",
  "signerPublicKey": "<base64 SPKI>" }
```

An ack's signature covers `agledger.federation.ack.v1:<kind>:<recordId>:<value>:<serverTimestamp>`,
with `kind` one of `ack` (a state transition, `value` the state), `signal` (`value` the
recommendation) or `dispute` (`value` the action), and `recordId` the id the peer sent. A
counter-signature covers `agledger.federation.co-sign.v1:` followed by the RFC 8785 form of
`claim`. The claim holds exactly `recordId`, `outcome` (`accept`, `reject` or null), `recommendation`,
`outcomeHash`, `state`, `performerHubId` and `validUntil`; the request's `idempotencyKey` and
`schemaRef` are not part of it. Both use the signature spelling given for a wire message, under
the signing Server's ML-DSA-87 or ES384 federation key. A failure carries
`FEDERATION_SIGNATURE_INVALID`.

Each signature covers its own domain prefix, so a signature made for one domain does not verify as
another: a transport signature (`agledger.federation.v2:`) presented as a counter-signature, or an
ack signature presented under another `kind`, fails.

## Export walks: `bulk` and `schema-chain`

A walk vector is a directory of page files and nothing else. `pages` lists them in the order the
Server served them. A `.json` page is the response body. A `.ndjson` page is one `kind: "metadata"`
line followed by one `kind: "entry"` line per row; the metadata line carries the fields of
`exportMetadata` at its top level, beside `chainMetadata`, `verificationGuide` and the pagination
fields. A bulk page's NDJSON metadata line and its JSON body carry the same fields but `data`.

```jsonc
{
  "file": "bulk/valid",
  "kind": "bulk",
  "pages": ["bulk/valid/page-01.json", "bulk/valid/page-02.json"],
  "expect": "pass",
  "expectVerdict": "trusted",          // asserted only where present
  "expectWalkComplete": true,          // whether the last page ends the walk
  "expectChains": [ { "chainKey": "<uuid>", "firstPosition": 1, "lastPosition": 6, "entries": 6 } ],
  "failureCode": "CHAIN_POSITION_GAP", "brokenAt": 3, "brokenChain": "<uuid>",   // on a fail
  "options": { "trustAnchors": ["sha256:<64 hex>"] }
}
```

A reader is given the pages and `options`, and nothing else: no read time and no query.

- **Chains.** A bulk walk holds rows of many chains, ordered by row id and not by chain. Group rows
  by `recordId` and order each group by `chainPosition`; a page can end inside a chain a later page
  continues. A platform key's walk also holds the platform-ops chain, under the record id
  `00000000-0000-0000-0000-000000000000`. `expectChains` gives each chain's first and last position
  held and its row count; in a schema-chain vector the one chain's key is
  `chainMetadata.checkpointKey`.
- **Windows.** A `from` or `to` bound trims a chain at its ends only. A chain whose first row held
  is above position 1 is a window: that row's `previousHash` names an entry the walk does not hold,
  and that is not a failure. A hole between two rows held of one chain is `CHAIN_POSITION_GAP`, at
  the row after the hole. A vector over a windowed walk asserts no verdict.
- **Read time.** Each page carries `exportMetadata.exportDate`, the instant the Server read it. A
  row with the batch marker and no `batch` proof is judged against the `exportDate` of its own page:
  written within the grace before it, the row is pending and the walk passes; written earlier, it
  fails `BATCH_UNATTESTED`. Batch heads are collected from every page's `exportMetadata.batchHeads`.
- **Held back.** A page with `heldBack: true` stopped at the visibility ceiling. It can be empty and
  hand back the cursor it was sent. A walk that goes on to a page with no `nextCursor` is complete;
  one that ends on a held-back page is not, and `expectWalkComplete` is false.
- **Schema chain.** `chainMetadata.orgId` names the org, or is null for the Server-wide chain. Every
  page carries `chainMetadata.checkpointEvidence`; it is read whole from one page. A walk of a
  Server with classical key history carries `exportMetadata.historySeals`, read as on a record
  export.
- **The Server's own answers** (`chainMetadata.hashChainValid`, `chainMetadata.chainIntegrity`) are
  what it found in what it held. A tampered vector leaves them as served.

A failure is the first failure of the first failing chain, with `brokenAt` its position and, in a
bulk vector, `brokenChain` its chain.

## Anchor vectors

```jsonc
{
  "file": "anchor/cut",
  "kind": "anchor",
  "export": "anchor/cut/export.json",
  "anchorDocuments": [ { "file": "anchor/cut/bucket/vault-anchors/<instanceId>/<recordId>/4.json",
                         "objectKey": "vault-anchors/<instanceId>/<recordId>/4.json" } ],
  "expect": "fail", "failureCode": "ANCHOR_CHAIN_CUT", "brokenAt": 4,
  "options": { "trustAnchors": ["sha256:<64 hex>"] }
}
```

`export` is a record export. Each anchor document is the object the Server wrote to its anchor
bucket, version 2, under `objectKey`. The fork vector holds two documents with one object key, in
`bucket-a` and `bucket-b`. The comparison is the one `verificationGuide` gives for
`exportMetadata.checkpointEvidence`: keep a document whose envelope verifies under an anchored key
for this chain, judge those whose signed `cwt.iat` is at or before `anchorsJudgedThroughIat`, and for
a judged anchor at position P:

- P above `lastEntryPosition`: `ANCHOR_CHAIN_CUT`;
- the entry at P carries another `payloadHash` than the signed tip: `ANCHOR_CHAIN_REWRITTEN`;
- two kept documents sign different tips for P: `ANCHOR_FORK`, whichever the export agrees with.

`brokenAt` is P. A cut or rewrite is accounted for, and the vector passes, when an entry of
`acknowledgedRewinds` verifies and its signed `predicate.payload.coveredFindings` lists this chain
with lo < P <= hi, lo at or below `lastEntryPosition`, signed after the anchor. An acknowledgement
that does not verify is `REWIND_ACKNOWLEDGEMENT_INVALID`.

Where more than one applies, the first failure is, in order: an acknowledgement that does not
verify, a fork, then a cut or a rewrite. The fork vector's first document alone would read as a
rewrite; with both documents the answer is the fork.

## Attestation vectors

```jsonc
{
  "file": "attestation/valid",
  "kind": "attestation",
  "export": "attestation/valid/export.json",
  "complianceRecords": ["attestation/valid/compliance-record.json"],
  "expect": "pass",
  "options": { "trustAnchors": ["sha256:<64 hex>"] }
}
```

`export` is a record export whose chain holds a `COMPLIANCE_ATTESTATION` entry. Each compliance
record is a `GET /v1/records/{id}/compliance-records/{complianceRecordId}` response. The entry signs
`complianceRecordId`, `recordType`, `attestedBy`, `attestedAt` and `contentHash`, which is `sha256:`
followed by the lowercase hex SHA-256 of the RFC 8785 form of the record's `attestation` object
alone. A body that does not hash to the signed value is `CONTENT_HASH_MISMATCH`; a body that does,
on a row whose `recordType`, `attestedBy` or `attestedAt` differs from the signed one, is
`CONTENT_FIELD_DRIFT`. `brokenAt` is the entry's chain position.
