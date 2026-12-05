/**
 * Canonical failure taxonomy for AGLedger offline verification.
 *
 * One enum, shared by every surface (SDK /verify, CLI, MCP, @agledger/verify,
 * and, by mirroring these exact strings, the independent Python verifier).
 * SCREAMING_SNAKE to match the API's RFC 9290 problem-detail codes
 * (VALIDATION_ERROR, RATE_LIMIT_EXCEEDED, …), namespaced by sub-system:
 *
 *   CHAIN_*      per-record (and per-org schema-event) hash-chain entry checks
 *   CHECKPOINT_* vault checkpoint cross-check against the live chain
 *   TENANT_*     org_admin_reads Merkle log + signed tree heads, their
 *                inclusion proofs and witness co-signatures
 *   KEY_*        the vault key statements themselves (the key registry)
 *   BATCH_*      entries signed through a batch head (the batched cadence);
 *                Server mirrors of `batch_unattested`, `batch_leaf_mismatch`
 *                and `batch_head_invalid`
 *   HISTORY_*    what classical keys signed, held to the history seal an
 *                ML-DSA key signed at their retirement
 *   EXPORT_*     the pages of a cross-record export walk, held to each other,
 *                and the read time an export or a page states, held to the
 *                signed times of what it holds
 *   <bare>       input/format-level failures that precede any chain walk
 *
 * Every code carries an actionable next step (`suggestion`) so a result is a
 * directive, not just a verdict.
 *
 * Codes whose meaning is easy to misread:
 *   - CHAIN_PAYLOAD_BINDING_MISMATCH  a binding-integrity check: the signed
 *                                payload's STRUCTURE no longer matches the
 *                                canonical projection of the row columns it is
 *                                bound to.
 *   - CHAIN_SIGNATURE_MISSING_KEY means "no key available for this id"; the
 *                                caller-policy case (requireKeyId / out-of-band-
 *                                only) splits out to CHAIN_KEY_POLICY_VIOLATION so
 *                                a retired/wrong-key policy hit is alertable apart
 *                                from a benign missing key.
 *   - CHAIN_KEY_EXPIRED        temporal key-validity: entry written after the
 *                                signing key's retired_at, or after its
 *                                distrustedKeys cutoff.
 *   - CHAIN_KEY_NOT_YET_ACTIVE  entry written before the key's activated_at.
 *                                Split from CHAIN_KEY_EXPIRED so a consumer is
 *                                not told "expired" about a key that had not
 *                                started yet.
 *   - CHAIN_EMPTY              a chain/vault with nothing to verify is a non-clean
 *                                verdict, never a silent pass.
 *
 * Codes that mirror a Server-side check:
 *   - CHAIN_ENTRY_UNSIGNED     Server mirror of `signature_missing`: an entry with
 *                                no signing key id after a signed entry in its
 *                                chain, or written at or after the earliest
 *                                activatedAt in the key set. Earlier unsigned
 *                                entries stay reduced coverage.
 *   - CHECKPOINT_UNSIGNED      Server mirror of `checkpoint_unsigned`: the same
 *                                instant, applied to an unsigned checkpoint.
 *   - TENANT_READ_LEAF_UNSIGNED and TENANT_CHECKPOINT_UNSIGNED  the same two
 *                                rules on the org_admin_reads log (Server
 *                                `leaf_signature_missing`, `checkpoint_unsigned`).
 *   - CHAIN_SIGNING_KEY_UNANCHORED  Server mirror of `signing_key_unanchored`:
 *                                the entry's key is not linked by signed key
 *                                statements to a pinned trust anchor. With
 *                                CHECKPOINT_KEY_UNANCHORED,
 *                                TENANT_READ_KEY_UNANCHORED and
 *                                TENANT_CHECKPOINT_KEY_UNANCHORED for the
 *                                Server's `checkpoint_key_unanchored` and
 *                                `leaf_key_unanchored`.
 *   - CHECKPOINT_KEY_NOT_YET_ACTIVE, CHECKPOINT_KEY_EXPIRED, and the
 *     TENANT_READ_KEY_* and TENANT_CHECKPOINT_KEY_* pairs  Server mirror of
 *                                `checkpoint_key_not_yet_active`,
 *                                `checkpoint_key_expired`, `leaf_key_not_yet_active`
 *                                and `leaf_key_expired`: a vault checkpoint, a
 *                                read-log leaf or a read-log tree head written
 *                                outside its signing key's signed window, by
 *                                the rule CHAIN_KEY_NOT_YET_ACTIVE and
 *                                CHAIN_KEY_EXPIRED apply to entries.
 *   - CHECKPOINT_ACCOUNTED_ONLY, CHECKPOINT_ACCOUNTED_RUN_EXCEEDED  Server mirror
 *                                of `accounted_checkpoint_only` and
 *                                `checkpoint_accounted_run_exceeded`: what a
 *                                chain is left with when the checkpoints a
 *                                distrustedKeys entry accounts for are set aside.
 *   - KEY_STATEMENT_INVALID, KEY_CLOSURE_INVALID, CHAIN_KEY_WINDOW_DRIFT
 *                                Server mirrors of the key registry findings
 *                                `key_statement_invalid`, `key_closure_invalid`
 *                                and `key_window_drift`. They are about the
 *                                registry, not about any one entry.
 *   - CHECKPOINT_CLAIM_MISMATCH, TENANT_READ_CLAIM_MISMATCH,
 *     TENANT_CHECKPOINT_CLAIM_MISMATCH  Server mirrors of the vault's
 *                                `checkpoint_claim_mismatch` and the read log's
 *                                `leaf_claim_mismatch` and
 *                                `checkpoint_claim_mismatch`: the claim signed
 *                                inside the envelope does not decode, or says
 *                                something the row's columns do not.
 *
 * Server-side cert re-checks are not mirrored here. The Server's chain
 * verification also reports `cert_missing`, `cert_actor_drift`,
 * `cert_window_drift`, `cert_expired` and `agent_signature_invalid`, by
 * comparing what an entry sealed in `predicate.on_behalf_of.cert` against the
 * Server's cert record. Neither the export nor the dump carries that
 * record, so an offline verifier cannot reproduce those comparisons, and it
 * does not need to: it trusts only the signed bytes, which already fix the
 * sealed cert id, thumbprint and expiry. The one cert-related check that can
 * run offline is the agent signature, and only when the caller supplies the
 * cert's public key (CHAIN_AGENT_SIGNATURE_INVALID below).
 */

export type FailureCode =
  // --- input / format (precede the chain walk) ---
  | 'UNSUPPORTED_FORMAT'
  | 'EXPORT_PAGE_CONFLICT'
  | 'EXPORT_READ_TIME_INVALID'
  | 'CHAIN_EMPTY'
  // --- per-record / per-org-schema hash chain ---
  | 'CHAIN_POSITION_GAP'
  | 'CHAIN_GENESIS_INVALID'
  | 'CHAIN_LINK_BROKEN'
  | 'CHAIN_HASH_MISMATCH'
  | 'CHAIN_MALFORMED_ENTRY'
  | 'CHAIN_COSE_DECODE_FAILED'
  | 'CHAIN_COSE_HEADER_MISMATCH'
  | 'CHAIN_PAYLOAD_BINDING_MISMATCH'
  | 'CHAIN_OIDC_ACTOR_MISMATCH'
  | 'CHAIN_SIGNATURE_INVALID'
  | 'CHAIN_SIGNATURE_MISSING_KEY'
  | 'CHAIN_KEY_POLICY_VIOLATION'
  | 'CHAIN_KEY_EXPIRED'
  | 'CHAIN_KEY_NOT_YET_ACTIVE'
  | 'CHAIN_ALG_MISMATCH'
  | 'CHAIN_UNSUPPORTED_ALGORITHM'
  | 'CHAIN_SIGNING_KEY_DRIFT'
  | 'CHAIN_ACTOR_ATTRIBUTION_MISMATCH'
  | 'CHAIN_AGENT_SIGNATURE_INVALID'
  | 'CHAIN_FEDERATION_WIRE_INVALID'
  | 'CHAIN_EVIDENCE_BINDING_MISMATCH'
  | 'CHAIN_ENTRY_UNSIGNED'
  | 'CHAIN_SIGNING_KEY_UNANCHORED'
  | 'CHAIN_KEY_WINDOW_DRIFT'
  // --- vault checkpoints ---
  | 'CHECKPOINT_ROW_MISSING'
  | 'CHECKPOINT_HASH_MISMATCH'
  | 'CHECKPOINT_SIGNATURE_INVALID'
  | 'CHECKPOINT_UNSIGNED'
  | 'CHECKPOINT_KEY_UNANCHORED'
  | 'CHECKPOINT_CLAIM_MISMATCH'
  | 'CHECKPOINT_KEY_NOT_YET_ACTIVE'
  | 'CHECKPOINT_KEY_EXPIRED'
  | 'CHECKPOINT_ACCOUNTED_ONLY'
  | 'CHECKPOINT_ACCOUNTED_RUN_EXCEEDED'
  | 'CHECKPOINT_COVERAGE_MISMATCH'
  // --- the anchor bucket and the acknowledgements of lost history ---
  | 'ANCHOR_CHAIN_CUT'
  | 'ANCHOR_CHAIN_REWRITTEN'
  | 'ANCHOR_FORK'
  | 'REWIND_ACKNOWLEDGEMENT_INVALID'
  // --- compliance attestation bodies ---
  | 'CONTENT_BINDING_MALFORMED'
  | 'CONTENT_HASH_MISMATCH'
  | 'CONTENT_FIELD_DRIFT'
  | 'CONTENT_ROW_UNSIGNED'
  // --- SCITT Receipts on a ?receipts=true export ---
  | 'RECEIPT_INVALID'
  // --- the batched signing cadence ---
  | 'BATCH_UNATTESTED'
  | 'BATCH_LEAF_MISMATCH'
  | 'BATCH_HEAD_INVALID'
  // --- federation signatures and key history read on their own ---
  | 'FEDERATION_SIGNATURE_INVALID'
  | 'FEDERATION_KEY_HISTORY_INVALID'
  // --- the history seal over what classical keys signed ---
  | 'HISTORY_SEAL_INVALID'
  | 'HISTORY_SEAL_EXCEEDED'
  | 'HISTORY_SEAL_MISSING_CHAIN'
  // --- the issuer the Server signs under ---
  | 'CHAIN_ISSUER_CHANGE_UNEXPLAINED'
  // --- org_admin_reads Merkle log + STH ---
  | 'TENANT_READ_LEAF_HASH_MISMATCH'
  | 'TENANT_READ_LEAF_INDEX_GAP'
  | 'TENANT_READ_SIGNATURE_INVALID'
  | 'TENANT_READ_LEAF_UNSIGNED'
  | 'TENANT_READ_KEY_UNANCHORED'
  | 'TENANT_READ_CLAIM_MISMATCH'
  | 'TENANT_READ_OIDC_MISMATCH'
  | 'TENANT_READ_KEY_NOT_YET_ACTIVE'
  | 'TENANT_READ_KEY_EXPIRED'
  | 'TENANT_CHECKPOINT_LEAF_COUNT_MISMATCH'
  | 'TENANT_CHECKPOINT_ROOT_MISMATCH'
  | 'TENANT_CHECKPOINT_SIGNATURE_INVALID'
  | 'TENANT_CHECKPOINT_UNSIGNED'
  | 'TENANT_CHECKPOINT_KEY_UNANCHORED'
  | 'TENANT_CHECKPOINT_CLAIM_MISMATCH'
  | 'TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE'
  | 'TENANT_CHECKPOINT_KEY_EXPIRED'
  | 'TENANT_CHECKPOINT_FORK'
  | 'TENANT_CHECKPOINT_COSIGNATURE_INVALID'
  | 'TENANT_READ_PROOF_INVALID'
  // --- vault key statements ---
  | 'KEY_STATEMENT_INVALID'
  | 'KEY_CLOSURE_INVALID';

/**
 * Actionable next step per failure code. Kept terse and operational: what the
 * verifier's caller (auditor, compliance team, or agent) should do next.
 */
const SUGGESTIONS: Record<FailureCode, string> = {
  UNSUPPORTED_FORMAT:
    'This verifier reads exportFormatVersion 2.0 / RFC8949-CDE canonicalization. Re-export the chain from a current AGLedger instance, or upgrade the verifier to match the producing Server.',
  EXPORT_PAGE_CONFLICT:
    'Two pages of one export walk carry different bytes under the same id: a vault key, a key statement, the window of a key (other than one closing), a batch head, a history seal, or an entry at one chain position. Each page is read from the same tables, so one of the pages was edited after the Server wrote it. Fetch the walk again from the first page and compare.',
  EXPORT_READ_TIME_INVALID:
    'The export or page states a read time (exportDate, checkpointEvidence.evidenceReadAt or anchorsJudgedThroughIat) earlier than the signed iat of an entry or checkpoint it holds: it was read after that entry was signed, so the stated time was edited. A backdated read time can set aside an anchor that shows the chain was cut. Fetch the export again from the Server and verify it, giving the time you read it.',
  CHAIN_EMPTY:
    'No entries were present to verify. Confirm the record id / dump directory is correct and that the chain has not been truncated to zero rows.',
  CHAIN_POSITION_GAP:
    'A chain position is missing or out of order. The chain was truncated or reordered. Obtain a complete, unmodified export/dump from the operator and re-run.',
  CHAIN_GENESIS_INVALID:
    'The first entry must carry previousHash = null. A non-null genesis link means the head of the chain was removed. Request the full chain from position 1.',
  CHAIN_LINK_BROKEN:
    'An entry\'s previousHash does not match the prior entry\'s payloadHash. The chain was edited between these two entries. Treat every entry from this position on as untrusted.',
  CHAIN_HASH_MISMATCH:
    'sha256(cose_sign1) does not equal the stored payloadHash. The envelope bytes or the stored hash were altered. The signed bytes are authoritative; the row was tampered with.',
  CHAIN_MALFORMED_ENTRY:
    'An entry is missing a field the Server writes on every entry (coseSign1, payloadHash, or a parseable createdAt where a key window or the start of signing needs one), or carries it as another type. The export/dump is incomplete or was edited, and an entry the verifier cannot place is never read as early unsigned history. Regenerate the export/dump from the operator and re-run.',
  CHAIN_COSE_DECODE_FAILED:
    'The COSE_Sign1 envelope did not decode as a tagged 4-element structure. The signed bytes are corrupt. Regenerate the export/dump.',
  CHAIN_COSE_HEADER_MISMATCH:
    'The position/previousHash signed in the COSE protected header disagree with the row columns. The visible columns were renumbered after signing. Trust the signed header, not the columns.',
  CHAIN_PAYLOAD_BINDING_MISMATCH:
    'The signed payload\'s structure no longer matches the canonical projection of the row columns it is bound to: the visible (denormalised) payload was altered after signing. This is a binding-integrity failure, not a judgement on content.',
  CHAIN_OIDC_ACTOR_MISMATCH:
    'The denormalised actor OIDC issuer/subject columns disagree with the identity signed in predicate.on_behalf_of. The actor columns were tampered with after signing.',
  CHAIN_SIGNATURE_INVALID:
    'The COSE_Sign1 signature did not verify against the entry\'s signing key, under the algorithm that key commits to. The entry was forged or altered: obtain the verification keys out of band and re-run.',
  CHAIN_SIGNATURE_MISSING_KEY:
    'No public key was available for the entry\'s signingKeyId. Supply the key out of band (GET /v1/verification-keys or /.well-known/scitt-keys) and re-run.',
  CHAIN_KEY_POLICY_VIOLATION:
    'The entry\'s signing key violates the caller\'s key policy (requireKeyId, or requireSuppliedKeys refusing a key the artifact embeds). Re-run with the expected key id, or supply the keys yourself. Where a key came from does not make it trusted: pin a trust anchor (trustAnchors) for that.',
  CHAIN_KEY_EXPIRED:
    'The entry was written AFTER its signing key was retired, or after the instant distrustedKeys (VAULT_DISTRUSTED_KEYS on the Server) gives for that key; the detail says which. Possible use of a compromised key: check the key rotation and retention record for that key id.',
  CHAIN_KEY_NOT_YET_ACTIVE:
    'The entry was written BEFORE its signing key was activated. Not a rotation problem: the usual causes are a backdated entry or clock skew between the signer and the key registry. Compare the entry write time against the key activation time before treating this as tamper.',
  CHAIN_ALG_MISMATCH:
    'The algorithm in the signed protected header (label 1) is not one the entry\'s trusted verification key can produce, or the key registry\'s declared algorithm contradicts the key material itself. Tamper class: the header alg or the key registry was rewritten. Treat the entry as forged; obtain the verification keys out of band and re-run.',
  CHAIN_UNSUPPORTED_ALGORITHM:
    'The entry\'s trusted verification key commits to a signature algorithm that could not be computed, either because this verifier build does not implement it or because the host runtime refused it. The detail names the algorithm, and the cause where it is known. The chain is NOT verified, and this is NOT tamper evidence: the signature was never checked. Upgrade the verifier, or re-run on a host without the restriction. Never treat this result as a pass.',
  CHAIN_SIGNING_KEY_DRIFT:
    'The entry\'s signingKeyId column names a different key than the signature-covered kid in the COSE protected header. The column is a denormalized convenience and was rewritten after signing (possibly to point verification at another key). Trust the signed kid; treat the row as tampered.',
  CHAIN_ACTOR_ATTRIBUTION_MISMATCH:
    'The entry\'s actorId / actorOwnerId columns name a different actor than the signature-covered actor claim in the COSE protected header (CWT_Claims label 15, private label -65539). The columns are the projection a report displays and they were rewritten after signing, re-attributing the action to another actor. Trust the signed claim; treat the row as tampered and re-obtain the export from the operator.',
  CHAIN_AGENT_SIGNATURE_INVALID:
    'The agent signature sealed in predicate.on_behalf_of.agent_signature does not verify under the supplied key whose RFC 7638 thumbprint the entry itself names, or is sealed in a shape nothing can verify. The Server checks this signature at intake and the envelope signature says the Server wrote it, so this is not a caller mistake: treat the agent attribution of this entry as unproven and escalate to the operator.',
  CHAIN_FEDERATION_WIRE_INVALID:
    'The federation message sealed in payload.wire does not hold: its body no longer hashes to the bodyHash the sender signed, the entry asserts a state, type, recommendation or dispute the sealed body does not carry, or (under the sender\'s federation key you supplied) the signature does not verify or the sealed senderPublicKey is not that key. The receiving Server verified the message at intake and signed this entry, so this is not a caller mistake: treat what the entry says the peer asserted as unproven and escalate to both operators.',
  CHAIN_EVIDENCE_BINDING_MISMATCH:
    'An evidence body inlined in the export (entries[].evidence, from ?evidence=true) does not hash to the payload.evidenceHash or payload.payloadHash its entry signs, or sits on an entry that signs no such hash. The body is an unsigned projection whose only authority is that hash, so it was edited after export or attached where it does not belong. Trust the signed hash, not the body: re-obtain the evidence from the operator and re-bind it (SHA-256 over its RFC 8785 form).',
  CHAIN_ENTRY_UNSIGNED:
    'The entry carries no signing key id where the install could not have written an unsigned entry: after a signed entry in the same chain, or at or after the earliest activation time in the signing key set (retired keys included). From that instant every writer holds a registered key, so this is what a writer without one leaves on the chain, or a signed row whose key id was nulled. Treat the entry as forged and escalate to the operator. Unsigned entries from before the first key activation stay reduced signature coverage, not a break.',
  CHAIN_SIGNING_KEY_UNANCHORED:
    'The entry is signed by a key that no signed key statement links to a trust anchor you pinned. Anything with write access to the Server\'s database can register a key and sign entries with it; what it cannot write is a statement signed by a key you trust. Treat the entry as forged. If the key is one you vouch for, pin it (trustAnchors) from a source outside the Server, never from the document that served it.',
  CHAIN_KEY_WINDOW_DRIFT:
    'A key registry column (activatedAt, retiredAt or status in a dump row or key document) differs from the value its signed key statements carry. The signed value is the one entries are graded against; the column was rewritten, or the retirement was written without its closure statement. Treat the registry as tampered and compare it with the Server\'s own scan (key_window_drift). Where the detail names a distrust entry the listing says the Server applies (distrustedFrom, VAULT_DISTRUSTED_KEYS), the listed retirement may be that entry\'s cut, which the verifier was not given or was given at another instant; the listing\'s word is unsigned, so it stays tampering until the Server\'s operator confirms the entry.',
  CHECKPOINT_ROW_MISSING:
    'A signed checkpoint anchors a position that has no matching chain row. Chain entries below a checkpoint were removed out of band. The checkpoint is proof of the missing entries. On a record export the position is the one the export states (exportMetadata.expectedEntries): fetch the export again and verify the file exactly as served.',
  CHECKPOINT_HASH_MISMATCH:
    'A checkpoint\'s payloadHash does not match the chain row at its position. The chain diverged from what was checkpointed. Treat the chain as tampered.',
  CHECKPOINT_SIGNATURE_INVALID:
    'A checkpoint\'s COSE_Sign1 signature did not verify. The checkpoint was forged or altered. Re-run with out-of-band verification keys.',
  CHECKPOINT_UNSIGNED:
    'A checkpoint carries no signing key id but was written at or after the earliest activation time in the signing key set (retired keys included), when every writer holds a registered key. The checkpoint was forged or its key id nulled, and nothing it anchors can be trusted. Escalate to the operator.',
  CHECKPOINT_KEY_UNANCHORED:
    'A vault checkpoint is signed by a key that no signed key statement links to a trust anchor you pinned. Nothing it anchors can be trusted; treat it as forged (see CHAIN_SIGNING_KEY_UNANCHORED).',
  CHECKPOINT_CLAIM_MISMATCH:
    'The claim signed inside a vault checkpoint envelope does not decode, or says something the checkpoint row\'s columns do not (chain position, chain tip hash, subject digest or signed kid). A column was rewritten beside an intact envelope. Trust the signed claim, treat the checkpoint row as tampered, and obtain the dump from the operator again.',
  CHECKPOINT_KEY_NOT_YET_ACTIVE:
    'A vault checkpoint was written before the activation its signing key\'s statements sign. A checkpoint backdated under a later key, or a key used before its succession was recorded: treat what it anchors as unproven and compare with the Server\'s own scan (checkpoint_key_not_yet_active).',
  CHECKPOINT_KEY_EXPIRED:
    'A vault checkpoint was written after its signing key was retired, or after the instant distrustedKeys gives for that key; the detail says which. Possible use of a compromised key: check the rotation record for that key id, and treat what the checkpoint anchors as unproven.',
  CHECKPOINT_ACCOUNTED_ONLY:
    'A chain has no entry in the dump, and its only checkpoints are ones a distrustedKeys entry accounts for. Nothing vouches for the chain and nothing explains its absence: a chain is never empty once written. Obtain the chain from a backup or replica and escalate to the operator (Server scan: accounted_checkpoint_only).',
  CHECKPOINT_ACCOUNTED_RUN_EXCEEDED:
    'More than 1000 checkpoints a distrustedKeys entry accounts for sit above the newest checkpoint that entry does not cover. A rotation writes a fresh checkpoint at the next tip, so a run this long is rows planted under the leaked key. Treat the chain as unanchored and escalate to the operator (Server scan: checkpoint_accounted_run_exceeded).',
  CHECKPOINT_COVERAGE_MISMATCH:
    'The coverage fields of exportMetadata.checkpointEvidence (coverage, lastEntryPosition, coveredThroughPosition, uncoveredFromPosition, uncoveredEntries) say something other than the entries the export carries and the checkpoint it embeds. The Server computes them from the chain it exported, so the block or the entries were edited after the export was written. Fetch the export again and verify the file exactly as served.',
  ANCHOR_CHAIN_CUT:
    'An anchor document whose checkpoint verifies under a published key, signed before the chain was read, names a chain position above the last entry the export or dump carries. Entries from the last one carried through that position are missing, and no acknowledgement of lost history that verifies covers them. Treat the chain as cut, ask the operator for the restore or deletion behind it, and compare with the Server\'s own anchor verification (POST /v1/admin/vault/anchors/verify and /reconcile).',
  ANCHOR_CHAIN_REWRITTEN:
    'An anchor document whose checkpoint verifies under a published key signs a chain tip at a position where the entry the export or dump carries has another payloadHash. The chain was written again at or below that position, and no acknowledgement of lost history that verifies covers it. Treat every entry at or below that position as rewritten and escalate to the operator.',
  ANCHOR_FORK:
    'Two anchor documents whose checkpoints verify under published keys sign different chain tips for the same chain position. A position is anchored once in the life of an install, so the position was anchored again over another history, and no acknowledgement of lost history that verifies covers it. Fetch every object version of that key from the bucket and escalate to the operator.',
  REWIND_ACKNOWLEDGEMENT_INVALID:
    'An acknowledgement of lost history the export lists (checkpointEvidence.acknowledgedRewinds) does not hold: its envelope does not decode as a signed RESTORE_EPOCH on the platform-ops chain, its signature does not verify under an anchored key inside that key\'s window at its signed iat, its row says something its envelope does not, or the unsigned coveredRanges copy differs from the signed coveredFindings. It covers nothing. The export lists the platform-ops rows the database holds, so such a row was written by something other than the Server\'s acknowledgement: verify a vault dump of the platform-ops chain and escalate to the operator.',
  CONTENT_BINDING_MALFORMED:
    'A COMPLIANCE_ATTESTATION or AI_IMPACT_ASSESSMENT entry signs a contentHash that is not sha256: then 64 lowercase hex characters, or an attestedAt that is not an RFC 3339 instant. The Server writes both in exactly those forms, so the entry was not written by it. Treat the entry as forged and escalate to the operator.',
  CONTENT_HASH_MISMATCH:
    'A compliance record body supplied for verification (the attestation object of GET /v1/records/{id}/compliance-records/{complianceRecordId}) does not hash, as SHA-256 over its RFC 8785 form, to the contentHash its COSE_Sign1 entry signs. The stored attestation was changed after the entry was signed, or the file is not the response as served. Fetch the compliance record again; if it still differs, the stored body was edited (Server check: content_hash_mismatch).',
  CONTENT_FIELD_DRIFT:
    'A field of a supplied compliance record (recordId, recordType, attestedBy or attestedAt) differs from the value its COSE_Sign1 entry signs. The stored row was edited after the entry was signed, or the file is not the response as served (Server checks: content_field_drift, content_row_record_mismatch).',
  CONTENT_ROW_UNSIGNED:
    'A supplied compliance record belongs to this record and no COMPLIANCE_ATTESTATION entry of its chain names it. The Server writes the row and its entry in one transaction, so the row was written without the entry, or the entry was removed (Server check: content_row_unsigned).',
  RECEIPT_INVALID:
    'A SCITT Receipt on a ?receipts=true export does not hold: it does not decode, its signature does not verify under the key its kid names, its inclusion proof does not reach the signed Merkle root from the entry\'s own COSE_Sign1 bytes, it names a leaf other than the entry\'s position or a tree larger than the chain, its key is not anchored, or only some entries carry one. The entry\'s chain checks still stand on their own; treat the Receipt as forged and fetch the export again with ?receipts=true.',
  BATCH_UNATTESTED:
    'An entry written under the batched signing cadence (batch marker in its protected header, empty signature) carries no inclusion proof, and was written longer before the artifact was cut than the Server lets an entry wait for its batch head. Nothing signs the entry: it is what a writer holding no key leaves on the chain, or an entry whose proof was removed. Fetch the export again; if the proof is still absent, compare with the Server\'s own scan (batch_unattested) and escalate to the operator.',
  BATCH_LEAF_MISMATCH:
    'A batched entry\'s inclusion proof does not reach the root its batch head signs from the entry\'s own leaf (chain key, chain position and payloadHash), or the batch leaf filed for it names another entry hash. The head does not cover these bytes: the entry or its proof was altered after the head was signed. Treat the entry as unsigned and re-obtain the artifact from the operator (Server scan: batch_leaf_mismatch).',
  BATCH_HEAD_INVALID:
    'The batch head a batched entry names is absent from the artifact, does not decode, signs another id, tree size, root or leaf format than it is filed under, or does not verify under an anchored key inside that key\'s window at the head\'s write time; the detail says which. Every entry the head covers is unattested. Re-obtain the artifact, verify with keys taken out of band, and compare with the Server\'s own scan (batch_head_invalid).',
  FEDERATION_SIGNATURE_INVALID:
    'A signature a Server returned to its federation peer does not hold: an acknowledgement (serverSignature) or a co-sign counter-signature is not in the one spelling its key\'s algorithm takes, is under a key that is not an ML-DSA-87 or ES384 federation key, or does not verify over its own domain and fields. A signature made for one domain or one acknowledgement kind does not verify as another.',
  FEDERATION_KEY_HISTORY_INVALID:
    'A federation key history does not hold for the key pinned beside it: the pin is not a key the history admits, the statement that admits it does not verify, or the document is another hub\'s. Pin a key the history lists (the hub\'s current key, or one you held before a change), or obtain the history from the hub\'s /.well-known/agledger-federation-keys.json again.',
  HISTORY_SEAL_INVALID:
    'The history seal that covers an entry signed by an Ed25519, ES256 or ES384 key does not hold: it does not decode, is not signed by an anchored ML-DSA key inside that key\'s window, is not bound both ways to the closure that retired its key, its inclusion proof does not reach the signed root, or the chain\'s entry at the sealed position is not the one the seal names. The seal is what an ML-DSA key signs over everything written under earlier keys, so nothing else vouches for the entry against a forged classical signature.',
  HISTORY_SEAL_EXCEEDED:
    'An entry signed by an Ed25519, ES256 or ES384 key sits above the position its chain had when the history seal covering that key was written. The retirement that writes a seal waits out every write under the retired key, so an entry under it past the sealed position was written with the key after its retirement.',
  HISTORY_SEAL_MISSING_CHAIN:
    'An entry is signed by an Ed25519, ES256 or ES384 key, and the history seal covering that key has no leaf for the entry\'s chain: the chain did not exist when the seal was written, so nothing that key signed can be on it.',
  CHAIN_ISSUER_CHANGE_UNEXPLAINED:
    'An entry is signed under an issuer (CWT iss) that no ISSUER_CHANGE_ANNOUNCED and ISSUER_CHANGED pair on the platform-ops chain accounts for. The Server refuses to boot under a new issuer without that procedure, so the entry was signed by a process configured outside it, or by a party writing the database directly. Treat entries under the unexplained issuer as unproven and escalate to the operator.',
  TENANT_READ_LEAF_HASH_MISMATCH:
    'An org_admin_reads leaf_hash does not match the RFC 9162 leaf hash of its envelope, sha256(0x00 || cose_sign1). The read-log leaf was altered after recording.',
  TENANT_READ_LEAF_INDEX_GAP:
    'org_admin_reads leaf indices are not gap-free for this org. A read-log entry was removed. Obtain the complete log.',
  TENANT_READ_SIGNATURE_INVALID:
    'An org_admin_reads leaf\'s COSE_Sign1 signature did not verify. The read-log leaf was forged or altered.',
  TENANT_READ_LEAF_UNSIGNED:
    'An org_admin_reads leaf carries the unsigned kid where the install could not have written one: after a signed leaf in the same org log, or at or after the earliest activation time in the signing key set. Treat the leaf as forged and escalate to the operator.',
  TENANT_READ_KEY_UNANCHORED:
    'An org_admin_reads leaf is signed by a key that no signed key statement links to a trust anchor you pinned. Treat the leaf as forged (see CHAIN_SIGNING_KEY_UNANCHORED).',
  TENANT_READ_CLAIM_MISMATCH:
    'The claim signed inside an org_admin_reads leaf envelope does not decode, or says something the leaf row\'s columns do not (position, previous_hash, record_id or subject digest). A column was rewritten beside an intact envelope. Trust the signed claim and treat the read-log leaf as tampered.',
  TENANT_READ_OIDC_MISMATCH:
    'An org_admin_reads row\'s actor_oidc_iss / actor_oidc_sub columns differ from the person its leaf signs as predicate.on_behalf_of.oidc, or name a person on a leaf that signs none. A column was rewritten beside an intact envelope: trust the signed identity and treat the row as tampered.',
  TENANT_READ_KEY_NOT_YET_ACTIVE:
    'An org_admin_reads leaf was written before the activation its signing key\'s statements sign. Treat the leaf as backdated or forged and compare with the Server\'s own scan (leaf_key_not_yet_active).',
  TENANT_READ_KEY_EXPIRED:
    'An org_admin_reads leaf was written after its signing key was retired, or after the instant distrustedKeys gives for that key; the detail says which. Possible use of a compromised key: check the rotation record for that key id.',
  TENANT_CHECKPOINT_LEAF_COUNT_MISMATCH:
    'A signed tree head commits to more leaves than the dump contains. The read log was truncated below a checkpoint.',
  TENANT_CHECKPOINT_ROOT_MISMATCH:
    'The RFC 9162 Merkle root recomputed over the leaves does not match the signed root_hash. The read log diverged from what was checkpointed.',
  TENANT_CHECKPOINT_SIGNATURE_INVALID:
    'A signed-tree-head COSE_Sign1 signature did not verify. The STH was forged or altered.',
  TENANT_CHECKPOINT_UNSIGNED:
    'An org_admin_reads signed tree head carries no signing key id but was written at or after the earliest activation time in the signing key set. The tree head was forged or its key id nulled; escalate to the operator.',
  TENANT_CHECKPOINT_KEY_UNANCHORED:
    'An org_admin_reads signed tree head is signed by a key that no signed key statement links to a trust anchor you pinned. Treat it as forged (see CHAIN_SIGNING_KEY_UNANCHORED).',
  TENANT_CHECKPOINT_CLAIM_MISMATCH:
    'The claim signed inside an org_admin_reads tree-head envelope does not decode, or says something the tree-head row\'s columns do not (position, chain_tip_hash, leaf count, subject digest or signed kid). A column was rewritten beside an intact envelope. Trust the signed claim and treat the tree-head row as tampered.',
  TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE:
    'An org_admin_reads signed tree head was written before the activation its signing key\'s statements sign. Treat the tree head as backdated or forged and compare with the Server\'s own scan (checkpoint_key_not_yet_active).',
  TENANT_CHECKPOINT_KEY_EXPIRED:
    'An org_admin_reads signed tree head was written after its signing key was retired, or after the instant distrustedKeys gives for that key; the detail says which. Possible use of a compromised key: check the rotation record for that key id.',
  TENANT_CHECKPOINT_FORK:
    'Two signed tree heads at the same tree_size carry different roots. This is a Server fork or signing-key compromise. Escalate immediately.',
  TENANT_CHECKPOINT_COSIGNATURE_INVALID:
    'A witness co-signature on an org_admin_reads signed tree head does not verify under the key you gave for its witnessKeyId, over the tree head\'s COSE_Sign1 bytes; or you required one and the tree head carries none under a key you gave. The Server stores the witness fields as given, so ask the witness whether it signed this tree head, and compare the tree head with the copy the witness kept.',
  TENANT_READ_PROOF_INVALID:
    'An org_admin_reads inclusion proof does not hold: its audit path does not walk the leaf hash at its index to the signed root of the tree head it is for, or it names a different leaf, tree size or root than the leaf and tree head given. Fetch the proof again for that tree head and leaf; a proof that still fails means the leaf is not in the log the tree head signed.',
  KEY_STATEMENT_INVALID:
    'A key statement does not verify, disagrees with the columns it was stored under, touches no anchored key, or was signed by a key after its closure or after the key was already admitted. It admits nothing. One that does not verify, or that a key signed after its closure, is what a writer with database access or a leaked retired key produces: have the operator retire that key with force and add it to VAULT_DISTRUSTED_KEYS, and pass the same entry as distrustedKeys.',
  KEY_CLOSURE_INVALID:
    'A key is retired with no closure that counts for it, or a closure is signed by a key the walk does not anchor, by a key after its own retirement, or dates a retirement before its subject was activated, or is signed by a key the walk reaches but does not anchor and retires an anchored key earlier, or with force, than any closure a published key signed (so a walk over the published key documents reads that key differently). A closure that still counts ends its subject\'s window whoever wrote it; if its signer leaked, have the operator add it to VAULT_DISTRUSTED_KEYS and pass the same entry as distrustedKeys.',
};

/** The actionable next step for a failure code. */
export function suggestion(code: FailureCode): string {
  return SUGGESTIONS[code];
}
