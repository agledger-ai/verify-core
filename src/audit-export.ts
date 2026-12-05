/**
 * Adapter: verify a live `/audit-export` JSON document (one record's chain).
 *
 * This is the customer/developer path: `client.records.getAuditExport(id)`
 * then `verifyAuditExport(...)`. It maps the export wire shape onto the shared
 * normalized entry and runs `verifyChain`.
 *
 * The three row-level input-gated checks run on the export path when the wire
 * carries their inputs (Server 0.26 and later): the `actorOidcSynthesized` flag +
 * `actorOidcIss/Sub` enable the OIDC-actor cross-check; `signingKeyWindows` +
 * per-entry `createdAt` enable temporal key-validity; and the per-entry
 * denormalized `payload` + `entryType` enable binding-integrity, the export's
 * own verificationGuide step 4. The binding check defends against post-export
 * tampering of the human-readable `payload`/`criteria` view: the verifier
 * re-decodes the signed predicate from `coseSign1` and deep-equals it against
 * the row `payload`, so a rewritten `payload` with an intact envelope fails
 * CHAIN_PAYLOAD_BINDING_MISMATCH (validated against a real Server v0.26.4
 * export; `buildPredicateForRow` reconstructs the signed predicate exactly).
 * Older exports without these fields stay `skipped_no_input`, surfaced in the
 * result so a caller never mistakes "not checked here" for "checked and passed".
 */
import {
  buildAgentKeyRegistry,
  buildKeyRegistry,
  earliestKeyActivation,
  verifyChain,
  type AgentKeyEntry,
  type CheckApplicability,
  type EvidenceBindingCounts,
  type HistorySealCounts,
  type KeyRegistry,
  type NormalizedEntry,
  type OptionalCheck,
  type SignatureCoverage,
  type SignatureOutcome,
  type VerificationKey,
} from './chain.js';
import type { FailureCode } from './failures.js';
import { instantMs, rfc3339Ms } from './instant.js';
import { BATCH_PENDING_GRACE_SECONDS } from './batch.js';

import { buildBatchHeadRegistry, type BatchHeadInput } from './batch-head.js';
import { planHistorySeals, type HistorySealInput, type HistorySealProofInput } from './history-seal.js';
import { assertKnownOptions } from './options.js';
import { verifyRewindAcknowledgements, type AcknowledgementReport, type AnchorDocumentInput } from './anchors.js';
import { readAcknowledgementSources, type AcknowledgementSource } from './acknowledgements.js';
import { decodeSignedClaim } from './claim.js';
import { readComplianceRecords, verifyAttestations, type AttestationReport, type ComplianceRecordInput } from './attestation.js';
import { verifyCheckpointCoverage, verifyExportAnchors, type CheckpointCoverageReport, type ExportAnchorsReport, type ExportAnchorsWalkView } from './export-anchors.js';
import { judgeListedCheckpoints, type ChainHeldTo, type ListedCheckpointView, type VaultCheckpointRow } from './walk-checkpoints.js';
import { decodeCoseSign1, decodePredicate, anchorAlgorithms, hasComputableAnchor, isVerifyingAsIfHostComputed, runtimeBelowFloor, uncomputableAlgorithms, verifyAsIfHostComputed, type AgentPublicKeyJwk, type RuntimeBelowFloor, type Uncomputable } from './primitives.js';
import { buildFederationKeyRegistry, type FederationKeyEntry } from './federation-wire.js';
import {
  type CheckpointEvidenceInput,
  type CheckpointEvidenceReport,
  type ReceiptCounts,
  verifyExportCheckpoint,
  verifyExportReceipts,
} from './export-evidence.js';
import {
  applyKeyTrust,
  assertNotPinnedAndDistrusted,
  computeKeyTrust,
  keyStatementsFromExport,
  statementsFromMap,
  reportKeyTrust,
  settleKeyTrust,
  sealedVerdict,
  unverifiableVerdict,
  pinReachesNoKey,
  verdictOf,
  type DistrustedKey,
  type KeyStatementInput,
  type KeyTrust,
  type KeyTrustReport,
  type PublishedKeyStatement,
  type TrustKeyInput,
  type Verdict,
} from './key-statements.js';

/** One entry of a `/audit-export` document. */
/** 0000-01-01T00:00:00Z, the earliest instant an RFC 3339 string can spell. */
const YEAR_ZERO_MS = -62_167_219_200_000;

export interface AuditExportEntryInput {
  /** 1-based chain position. Current exports emit `chainPosition`; pre-v0.25 used `position`. */
  chainPosition?: number;
  /** Legacy alias for `chainPosition`. */
  position?: number;
  /**
   * ISO-8601 write time. Where the walk needs it (a key window, or an unsigned
   * entry once signing began) a missing or unparseable one fails
   * CHAIN_MALFORMED_ENTRY.
   */
  createdAt?: string | null;
  /** OIDC issuer the actor was synthesized from (Server 0.26 and later). */
  actorOidcIss?: string | null;
  /** OIDC subject the actor was synthesized from (Server 0.26 and later). */
  actorOidcSub?: string | null;
  /** Tri-state `actor_oidc_synthesized` marker (Server 0.26 and later). Marker for the OIDC-actor check. */
  actorOidcSynthesized?: boolean | null;
  /**
   * API-key id of the credential that performed this state-change, mirroring
   * the row's `actor_key_id`. Signature-covered at CWT_Claims label 15 ->
   * private label -65539; present → the actor-attribution check runs.
   */
  actorId?: string | null;
  /** Role of that credential (`admin` / `agent` / `platform`), mirroring `actor_role`. */
  actorRole?: string | null;
  /** Owner id of that credential, mirroring `actor_owner_id`. */
  actorOwnerId?: string | null;
  /** The record this entry belongs to; pairs with `payload`/`entryType` to drive the binding check. */
  recordId?: string | null;
  /** The audit-vault entry type (e.g. `RECORD_CREATED`); drives the binding check's predicate reconstruction. */
  entryType?: string;
  /** The entry's readable `payload`, a projection of the signed predicate. Present → the binding-integrity check runs (verificationGuide step 4). */
  payload?: Record<string, unknown>;
  /**
   * The evidence body `?evidence=true` inlines: the completion evidence on a
   * COMPLETION_SUBMITTED entry, the filed payload on a DISPUTE_EVIDENCE entry.
   * Unsigned. Present → the evidence-binding check re-hashes it against the
   * signed `payload.evidenceHash` / `payload.payloadHash`.
   */
  evidence?: Record<string, unknown>;
  integrity: {
    payloadHash: string;
    previousHash: string | null;
    /** Base64-encoded canonical COSE_Sign1 envelope (RFC 9052). */
    coseSign1: string;
    signingKeyId: string | null;
    /** The Server's own verdict on the entry. Never read as one. */
    valid?: boolean;
    /**
     * Base64 SCITT Receipt (COSE_Sign1, draft-ietf-cose-merkle-tree-proofs)
     * on a `?receipts=true` export: an RFC 9162 inclusion proof of this
     * entry's `coseSign1` bytes in a Merkle tree over the record's chain,
     * signed by the vault signing key. Verified when present (`receipts`).
     */
    receipt?: string;
    /** On a creation entry: the Server's answer on whether the stored schema still matches the `schemaRef` the entry signs. Unsigned. */
    schemaBinding?: string;
    /**
     * On COMPLIANCE_ATTESTATION and AI_IMPACT_ASSESSMENT entries: the Server's
     * answer on whether the row the entry names still hashes to the signed
     * `payload.contentHash`. Unsigned; the signed hash is in the payload.
     */
    contentBinding?: string;
    /**
     * On an entry written under the batched signing cadence: the RFC 9162
     * inclusion proof from the entry's leaf to the root its batch head signs
     * (`exportMetadata.batchHeads`). Absent on a batched entry no head covers
     * yet. The entry is verified through it.
     */
    batch?: { batchId: string; leafIndex: number; treeSize: number; auditPath: string[] } | null;
  };
}

/** Per-key activation/retirement window; drives temporal key-validity (Server 0.26 and later). */
export interface SigningKeyWindow {
  activatedAt: string;
  retiredAt: string | null;
  /**
   * The Server's `VAULT_DISTRUSTED_KEYS` instant for the key, present only on
   * a key it names (RFC 3339 UTC, microsecond precision). Where it is earlier
   * than the retirement the key's closures sign, `retiredAt` is this instant
   * truncated to the millisecond. It changes only how the walk words a
   * finding on the window: see `TrustKeyInput.distrustedFrom`.
   */
  distrustedFrom?: string;
}

/** A `/audit-export` document (only the fields the verifier reads). */
export interface RecordAuditExportInput {
  exportMetadata: {
    recordId: string;
    exportFormatVersion?: string;
    canonicalization?: string;
    /** How many entries the Server wrote into this export. */
    totalEntries?: number;
    /**
     * Position of the record's latest signed checkpoint, or null when no
     * checkpoint has been written for it yet. The chain is held to it: fewer
     * entries than this is CHECKPOINT_ROW_MISSING.
     */
    expectedEntries?: number | null;
    signingPublicKeys?: Record<string, string>;
    /** keyId → activation/retirement window, the values the key statements sign. */
    signingKeyWindows?: Record<string, SigningKeyWindow>;
    /** keyId → the signed key statements admitting that key (API 2.0). Walked from `trustAnchors`. */
    signingKeyStatements?: Record<string, PublishedKeyStatement[]>;
    /**
     * `sha256:<hex>` of the exporting Server's own key. Reported against the
     * caller's anchors, never used as one: it is the artifact's word.
     */
    anchoredFrom?: string | null;
    /** The contract type the record was created under, as its creation entry signs it (`payload.schemaRef`). Unsigned copy. */
    /**
     * Absent from exports by older Servers. A field the Server could not
     * resolve is absent, never null.
     */
    schemaRef?: { publisher?: string; type?: string; version?: string; manifestDigest?: string } | null;
    /** The Server's answer on whether the stored schema still matches `schemaRef`. Unsigned. */
    schemaBinding?: string;
    /**
     * The record's latest signed checkpoint and how far it covers the chain
     * (Server 3.0.0 and later). The embedded checkpoint is verified
     * (`checkpoint_evidence`); the coverage fields are the Server's word.
     */
    checkpointEvidence?: CheckpointEvidenceInput | null;
    /** When the Server cut the export. Unsigned; it dates how long a batched entry with no proof has waited. */
    exportDate?: string;
    /**
     * The signed batch heads the export's batched entries name, each once
     * (a Server on the batched signing cadence). Verified under keys resolved
     * like the entries' keys, at each head's own `createdAt`.
     */
    batchHeads?: Array<{ id: string; signingKeyId: string; coseSign1: string; createdAt: string }>;
    /**
     * Every history seal the Server holds, each with this record chain's
     * inclusion proof, or `proof: null` where the seal has no leaf for it (a
     * chain created after the seal).
     */
    historySeals?: Array<{
      id: string;
      retiredKeyId: string;
      signingKeyId: string;
      treeSize: number;
      rootHash: string;
      coseSign1: string;
      createdAt: string;
      proof: { leaf: { chainKey: string; chainPosition: number; entryHash: string }; leafIndex: number; auditPath: string[] } | null;
    }>;
  };
  entries: AuditExportEntryInput[];
  /**
   * Self-describing verification guidance the Server ships in the export.
   * `unsignedFields` lists per-entry fields that are UNSIGNED display projections
   * (e.g. `actorDisplayName`) resolved at export time, not covered by the COSE_Sign1
   * signature. A PASS does NOT vouch for these labels. The attribution the guide
   * points at instead, `actorOwnerId`/`actorId`, IS signature-covered and IS
   * cross-checked here (`actor_attribution`). Surfaced on the result so a verdict
   * can say which labels it does not stand behind.
   */
  verificationGuide?: {
    unsignedFields?: string[];
  };
}

/**
 * Structural shape for a single supplied key in array form. Matches the SDK's
 * `VerificationKey` (the `.data[]` from `client.verificationKeys.list()`) plus
 * the SCITT COSE_KeySet (`/.well-known/scitt-keys`) entry shape; extra fields
 * are ignored. `publicKey` must be SPKI DER base64.
 */
export interface SuppliedKeyEntry {
  keyId: string;
  publicKey: string;
  /** Optional activation timestamp; feeds temporal key-validity when present. */
  activatedAt?: string;
  /** Optional retirement timestamp; `null` means "active, no scheduled retirement". */
  retiredAt?: string | null;
  /**
   * The key's signed statements, as `/v1/verification-keys` lists them. Walked
   * with the export's own when `trustAnchors` is given.
   */
  statements?: PublishedKeyStatement[];
}

export interface VerifyExportOptions {
  /**
   * Public keys the caller supplies (GET /v1/verification-keys,
   * /.well-known/scitt-keys, its own records). These override any key
   * embedded in the export under the same id. A key the Server serves comes
   * from its database, so supplying keys says where they came from, not that
   * they are trusted: pin `trustAnchors` for that.
   *
   * Accepts either form:
   *   - `Record<keyId, base64SpkiDer>`: the compact map shape
   *   - `SuppliedKeyEntry[]`: the natural shape returned by
   *     `client.verificationKeys.list().data` and SCITT COSE_KeySet listings
   *
   *   - `{ data: SuppliedKeyEntry[] }`: the `/v1/verification-keys` body as
   *     served, read as its `data`
   *
   * Anything else throws `TypeError` at the boundary.
   */
  publicKeys?: Record<string, string> | ReadonlyArray<SuppliedKeyEntry> | { data: ReadonlyArray<SuppliedKeyEntry> };
  /** Require every entry to reference this keyId (else CHAIN_KEY_POLICY_VIOLATION). */
  requireKeyId?: string;
  /**
   * Refuse keys embedded in the export: an entry whose only key is
   * export-embedded fails CHAIN_KEY_POLICY_VIOLATION.
   */
  requireSuppliedKeys?: boolean;
  /**
   * SPKI digests (`sha256:<64 hex>`) of vault keys pinned out of band: the
   * installer prints one, and the Server's `signing-key-digest.js` derives it
   * from a key. With at least one, the signed key statements the export
   * carries (`exportMetadata.signingKeyStatements`, plus any `statements` on
   * supplied keys) are walked from these anchors, every key is graded
   * anchored or not, an entry signed by a key the walk does not anchor fails
   * CHAIN_SIGNING_KEY_UNANCHORED, and each anchored key's window is the one
   * its statements sign. Without anchors the result says so in `keyTrust` and
   * `optionalChecks.key_anchoring`, and every key is taken on the word of
   * whoever embedded or supplied it. An empty array is the same as omitting
   * it: no walk runs and `keyTrust.status` is `no_anchor`. Malformed entries
   * throw `TypeError`.
   */
  trustAnchors?: readonly string[];
  /**
   * Keys distrusted from outside the database, in the Server's
   * `VAULT_DISTRUSTED_KEYS` form (`sha256:<64 hex>`, optionally
   * `@<RFC 3339 instant>`): what such a key stored at or after the instant
   * (with none, from the retirement a trusted key signed for it, and with
   * neither, ever) counts for nothing in the walk. Give auditors the entries
   * the operator set. Used only with `trustAnchors`: given without them it
   * throws `TypeError`, since nothing would apply it.
   */
  distrustedKeys?: ReadonlyArray<string | DistrustedKey>;
  /**
   * Public keys of agent ephemeral certs, as JWKs: the `publicKeyJwk`
   * the agent sent to `POST /v1/auth/oidc/cert`, which is also the `cnf.jwk`
   * claim inside the returned `certJws`. The export does not carry them.
   *
   * When an entry's signed payload carries a Server-validated
   * `predicate.on_behalf_of.agent_signature` and its sealed cert thumbprint
   * matches one of these keys, the signature is re-verified offline, proving
   * the cert holder signed that request-body hash without trusting the
   * Server's word for it. A key is matched only through the thumbprint the
   * entry signed, so where a key came from does not need to be trusted.
   * Anything that is not an agent cert key JWK throws `TypeError`.
   */
  agentKeys?: ReadonlyArray<AgentPublicKeyJwk | AgentKeyEntry>;
  /**
   * Federation keys of the Servers this one peers with, keyed by their hub id:
   * `{ [hubId]: publicKey }` or `[{ hubId, publicKey }]`, each key as base64
   * SPKI DER or base64 of the raw 32 bytes, as the peer registered it at
   * handshake. Take them from the peer's operator, not from this Server.
   *
   * A receiving Server's FEDERATION_* entries seal the peer's message as the
   * peer signed it (`payload.wire`). Every sealed message is held to its own
   * body hash and to the entry that carries it; one from a hub listed here also
   * has its signature re-verified under that key, which proves what the peer
   * asserted from this export alone. A failure is
   * CHAIN_FEDERATION_WIRE_INVALID. `result.federationWire` counts how many were
   * present, how many were verified under a key, and how many failed. A key that is not an
   * Ed25519 key throws `TypeError`.
   *
   * After a sender changes its federation key, entries from before the change
   * seal the earlier key. Give the list form an entry's `history`, the
   * sender's `GET /.well-known/agledger-federation-keys.json`, beside the key
   * you pinned: every key the history links to the pin through successions
   * both keys signed is trusted inside its window, placed by the message's
   * signed `wire.timestamp`. A second entry for the hub may pin a key the
   * history does not list, trusted on its own. A history that is another
   * hub's, carries a statement that does not verify, or lists none of the
   * hub's pins throws `TypeError`.
   */
  federationKeys?: Readonly<Record<string, string>> | ReadonlyArray<FederationKeyEntry>;
  /**
   * Accept a sealed federation message signed by a key its sender's history
   * had already retired (beyond the 300 second clock-skew allowance), counted
   * in `federationWire.afterRetirement`. For the short gap while a sender's
   * publisher restarts onto its new key. Without it such a message fails
   * CHAIN_FEDERATION_WIRE_INVALID, since a retired key signing later is also
   * what a leaked key does.
   */
  allowAfterRetirement?: boolean;
  /**
   * The number of entries the record's chain holds, obtained out of band (the
   * operator's statement, or your own count when you took the export). The
   * count the export states about itself sits in unsigned metadata, which
   * whoever removed entries can also remove; this one cannot be edited from
   * the document. An export carrying a different number of entries fails
   * CHAIN_POSITION_GAP. A non-negative integer: anything else throws
   * `TypeError`.
   */
  expectedEntryCount?: number;
  /**
   * Anchor documents read from the anchor bucket
   * (`vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`), each as
   * `{ source, document, objectKey? }` with `document` the parsed JSON. Each
   * checkpoint a document carries that verifies under the export's keys is
   * compared with the chain (`anchors`); an unaccounted cut, rewrite or fork
   * fails ANCHOR_CHAIN_CUT, ANCHOR_CHAIN_REWRITTEN or ANCHOR_FORK. Anything
   * else throws `TypeError`.
   */
  anchorDocuments?: ReadonlyArray<AnchorDocumentInput>;
  /**
   * Compliance records as `GET /v1/records/{id}/compliance-records/{complianceRecordId}`
   * serves them: one response, an array, or the list body `{ data: [...] }`.
   * Each is bound by its `id` to the COMPLIANCE_ATTESTATION entry that names
   * it, and its attestation is held to the signed contentHash
   * (`attestation_bodies`). Anything else throws `TypeError`.
   */
  complianceRecords?: ComplianceRecordInput | ReadonlyArray<ComplianceRecordInput> | { data: ReadonlyArray<ComplianceRecordInput> };
  /**
   * When the caller read the export (RFC 3339). Anchors are judged through
   * it, less one second, in place of the export's own
   * `checkpointEvidence.anchorsJudgedThroughIat`, which is unsigned. An
   * anchor whose checkpoint verifies and signs a position above the last
   * entry held is set aside as signed after the read only on a read time the
   * caller gave: on the export's own word, or with none, it holds the verdict
   * at best `unanchored` (`capped`). A time earlier than the signed `iat` of
   * an entry or of the embedded checkpoint the export holds throws
   * `TypeError` naming the entry: the export was read after it was signed.
   * Batched entries with no proof are still dated by `exportMetadata.exportDate`.
   */
  exportDate?: string;
  /**
   * Acknowledgements of lost history the export does not carry, each a parsed
   * document: a record export (read at
   * `exportMetadata.checkpointEvidence.acknowledgedRewinds`), a page of a bulk
   * export walk under a platform key (the RESTORE_EPOCH rows of its
   * platform-ops chain), or `acknowledgedRewinds` items. Each is verified
   * from its own envelope as the export's own are, and only its signed
   * `coveredFindings` are read; `suppliedAcknowledgements` reports each. One
   * that fails reads REWIND_ACKNOWLEDGEMENT_INVALID and covers nothing. A
   * `GET /v1/admin/vault/rewind` response carries no signed envelope, and any
   * other shape, throws `TypeError`.
   */
  acknowledgements?: ReadonlyArray<AcknowledgementSource>;
}

/**
 * Why a result that would read `trusted` reads `unanchored`.
 * - `read_time_not_given`: an anchor or a listed checkpoint above the last
 *   entry held was set aside on the artifact's own unsigned read time, or on
 *   none; the caller's read time (`exportDate`) decides it.
 * - `walk_not_read_to_end`: an export walk whose pages do not end at a null
 *   nextCursor, or show a page missing (`walk.incomplete`).
 * - `chain_set_undecided`: a listed checkpoint or an anchor of a chain the
 *   walk holds no entry of could not be placed inside or outside the walk's
 *   query (`chainSet`).
 */
export type VerdictCapReason = 'read_time_not_given' | 'walk_not_read_to_end' | 'chain_set_undecided';

/** One reason a result reads at best `unanchored`, with the sentence to show. */
export interface VerdictCap {
  reason: VerdictCapReason;
  detail: string;
}

/** A verdict held at best `unanchored` when any cap applies. */
export function capVerdict(verdict: Verdict, caps: readonly VerdictCap[]): Verdict {
  return verdict === 'trusted' && caps.length > 0 ? 'unanchored' : verdict;
}

export interface EntryVerificationResult {
  position: number;
  valid: boolean;
  code?: FailureCode;
  detail?: string;
  signature?: SignatureOutcome['state'];
}

/**
 * The checks `optionalChecks` reports on an export: the chain's, and
 * `entry_count`, which is `applied` when the chain's length was held to a
 * count (the export's own `expectedEntries` / `totalEntries`, or the
 * `expectedEntryCount` option) and `skipped_no_input` when none was given;
 * `checkpoint_evidence`, `applied` when the export embeds a checkpoint and it
 * was verified against the chain; and `receipts`, `applied` when the export
 * carries Receipts (`?receipts=true`) and each was verified.
 *
 * `anchors` is `applied` when `anchorDocuments` were given and at least one
 * checkpoint in them was compared with the chain, and `attestation_bodies`
 * when `complianceRecords` were given and at least one was held to an entry.
 */
export type ExportOptionalCheck = OptionalCheck | 'entry_count' | 'checkpoint_evidence' | 'receipts' | 'anchors' | 'attestation_bodies';

export interface VerifyExportResult {
  valid: boolean;
  totalEntries: number;
  verifiedEntries: number;
  brokenAt?: { position: number; code: FailureCode; detail?: string };
  entries: EntryVerificationResult[];
  recordId: string;
  /**
   * `signed` counts entries whose signature verified, `batched` how many of
   * those are signed through a batch head, `skipped` entries from before the
   * install began signing, and `pending` batched entries no head covers yet.
   */
  signatureCoverage: SignatureCoverage;
  /**
   * Which input-gated checks ran on this export.
   *
   * - `actor_attribution` flips to `applied` when the export carries the
   *   `actorId` / `actorRole` / `actorOwnerId` columns and the envelope carries
   *   the signed actor claim, which is every current export.
   * - `payload_binding`, `oidc_actor` and `key_temporal` flip to `applied`
   *   when the export wire carries their inputs (Server >= v0.26.x: per-entry
   *   `payload` + `entryType`, `actorOidcSynthesized`, `createdAt`, and
   *   `signingKeyWindows` in exportMetadata). Older exports without those
   *   fields stay `skipped_no_input`.
   * - `agent_signature` is `applied` only when `agentKeys` supplied the cert
   *   key for at least one Server-validated agent signature on the chain.
   * - `entry_count` is `applied` when the chain's length was held to a stated
   *   or supplied count, and `skipped_no_input` when the export states none
   *   and `expectedEntryCount` was not given.
   *
   * The applicability is surfaced so a caller never mistakes "not checked
   * here" for "checked and passed".
   */
  optionalChecks: Record<ExportOptionalCheck, CheckApplicability>;
  /**
   * How many signature checks resolved against supplied vs export-embedded
   * keys. Provenance only; whether a key is trusted is `keyTrust`.
   */
  keyProvenance: { supplied: number; embedded: number };
  /**
   * Whether the keys were anchored, and to what. `status: 'no_anchor'` means
   * no `trustAnchors` were given, and `status: 'no_anchored_signature'` that
   * they were but no entry verified under a key they anchor: either way the
   * verdict rests on nothing pinned, which is not a trusted verdict whatever
   * `valid` says (see `KeyTrustStatus`). Findings on
   * the key statements themselves (KEY_STATEMENT_INVALID, KEY_CLOSURE_INVALID,
   * CHAIN_KEY_WINDOW_DRIFT) are listed here and make `valid` false.
   */
  keyTrust: KeyTrustReport;
  /**
   * Per-entry fields the export self-describes as UNSIGNED display projections
   * (from `verificationGuide.unsignedFields`), e.g. `actorDisplayName`.
   * A valid signature does NOT cover these; the attribution that IS covered,
   * `actorOwnerId`/`actorId`, is cross-checked against the signed actor claim
   * (see `optionalChecks.actor_attribution`). Empty when the export carries no
   * such guidance. A caller surfacing a PASS should warn that these labels are
   * not vouched for.
   */
  unsignedProjectionFields: string[];
  /** Agent signatures present on the chain vs re-verified offline (see `agentKeys`). */
  agentSignatures: { present: number; verified: number };
  /**
   * Federation messages sealed on the chain (`payload.wire`) vs re-verified
   * under a `federationKeys` entry for their sender. Every present one held
   * to its body hash and to its entry; `failed` counts those that failed a
   * check, and `present - verified - failed` is the ones from a hub with no
   * key supplied. `afterRetirement` counts verified ones sealed under a key
   * the sender's history retired before the sender signed the message.
   */
  federationWire: { present: number; verified: number; failed: number; afterRetirement: number };
  /**
   * Inlined evidence bodies (`?evidence=true`) vs re-bound to the hash their
   * entry signs. A body that does not hash to it fails
   * CHAIN_EVIDENCE_BINDING_MISMATCH; `clientHashed` counts encrypted-mode
   * completions, whose signed hash covers a cleartext the export does not
   * carry. See `ChainResult.evidenceBinding`.
   */
  evidenceBinding: EvidenceBindingCounts;
  /**
   * How entries an Ed25519, ES256 or ES384 key signed stand against the
   * export's history seals. `unsealed` entries are valid and rest on their
   * classical signature alone; a result that carries any reads `unanchored`,
   * never `trusted`, and `unsealedKeys` says what would seal each key.
   */
  historySeal: HistorySealCounts;
  /**
   * The entry counts the export states, which the chain is held to.
   * `expectedEntries` is the position of the record's latest checkpoint
   * (null when the export names none) and `statedEntries` the number of
   * entries the Server wrote into the export (null when it does not say).
   * Fewer entries than `expectedEntries` fails CHECKPOINT_ROW_MISSING, and
   * fewer than `statedEntries` fails CHAIN_POSITION_GAP. With both null the
   * entry count is the file's own and is held to nothing.
   */
  entryCount: { expectedEntries: number | null; statedEntries: number | null };
  /**
   * The checkpoint `exportMetadata.checkpointEvidence` embeds, held to the
   * chain the way a dump's checkpoint is: the entry at its position must
   * exist and carry its signed tip hash, and its signature must verify under
   * a key resolved like the entries' keys. `state: 'absent'` when the export
   * embeds none, which holds the chain to nothing signed.
   */
  checkpointEvidence: CheckpointEvidenceReport;
  /** Receipts on a `?receipts=true` export: present vs verified. */
  receipts: ReceiptCounts;
  /**
   * The coverage fields of `checkpointEvidence` (`lastEntryPosition`,
   * `coveredThroughPosition`, `coverage`, `uncoveredFromPosition`,
   * `uncoveredEntries`) held to the entries and the embedded checkpoint. A
   * disagreement fails CHECKPOINT_COVERAGE_MISMATCH, and a last position above
   * the entries carried CHAIN_POSITION_GAP.
   */
  checkpointCoverage: CheckpointCoverageReport;
  /**
   * The acknowledgements of lost history `checkpointEvidence.acknowledgedRewinds`
   * lists, each verified from its own envelope. `linkChecked` is false: an
   * acknowledgement's link in the platform-ops chain is established only by a
   * dump of that chain.
   */
  acknowledgedRewinds: AcknowledgementReport;
  /** The supplied anchor documents against the chain (see `anchorDocuments`). */
  anchors: ExportAnchorsReport;
  /** The acknowledgements the caller gave (`acknowledgements`), each verified from its own envelope. */
  suppliedAcknowledgements: AcknowledgementReport;
  /**
   * Each reason the verdict reads at best `unanchored` although nothing
   * failed: see `VerdictCapReason`. Empty when none applies.
   */
  capped: VerdictCap[];
  /**
   * The COMPLIANCE_ATTESTATION and AI_IMPACT_ASSESSMENT entries: the signed
   * contentHash and attestedAt in the forms the Server writes, and each
   * supplied compliance record held to its entry (see `complianceRecords`).
   * Each entry's `serverContentBinding` is the export's
   * `integrity.contentBinding`: the Server's own statement, unsigned, and
   * kept out of the verdict.
   */
  attestations: AttestationReport;
  /**
   * The signature checks that could not be computed on this host or by this
   * build (`CHAIN_UNSUPPORTED_ALGORITHM`, wherever it was reported), and the
   * algorithms of the export's keys behind them, on any verdict. Where the
   * verdict is `unverifiable`, `unverifiableDetail` gives the sentence to show
   * for it.
   */
  uncomputable: Uncomputable;
  /**
   * Present only when the running Node.js is older than `NODE_FLOOR`, which
   * does not compute ML-DSA. Read it before the verdict: show
   * `belowFloorNotice(result.runtime)` first and do not act on the verdict
   * until the same input is verified on a Node.js at or above the floor.
   */
  runtime?: RuntimeBelowFloor;
  /**
   * `trusted`, `unanchored`, `unverifiable` or `failed` (see `Verdict`). Read
   * this rather than `valid` alone: a valid result with no `trustAnchors`, or
   * none that anchored a signature, is `unanchored`, which is not a trusted
   * verdict. So is a pinned result that failed only because the pin anchored
   * no signature (`valid: false`; see `verdictOf`). A result that
   * would be valid had the signature checks this host refused, under
   * algorithms this build supports, verified is `unverifiable` (`valid: false`;
   * see `isUnverifiable`): nothing was found wrong, and the signatures this
   * host refused were not verified.
   * A check under an algorithm this build cannot compute stays a failure. On a
   * `failed` result, `brokenAt` is the first failure that is not a check this
   * host or build could not compute.
   */
  verdict: Verdict;
}

const SUPPORTED_FORMAT_VERSION = '2.0';
const SUPPORTED_CANONICALIZATION = 'RFC8949-CDE';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Which of the Server's cross-record exports a document is, or null: a page
 * of `GET /v1/audit-vault/export` (`'bulk'`) or of
 * `GET /v1/audit-vault/schema-chain/export` (`'schema-chain'`). Both carry
 * their entries in `data` beside `chainMetadata`, where a record's audit
 * export carries `entries`. `verifyAuditExport` reads a record's audit export
 * and names the function that reads these: `verifyBulkExport` and
 * `verifySchemaChainExport`. An NDJSON page parsed line by line is read by
 * those functions as text.
 */
export function auditVaultExportKind(value: unknown): 'bulk' | 'schema-chain' | null {
  if (!isRecord(value) || !Array.isArray(value.data) || !isRecord(value.chainMetadata) || 'entries' in value) return null;
  return 'chain' in value.chainMetadata || 'checkpointKey' in value.chainMetadata ? 'schema-chain' : 'bulk';
}

/** What reads a cross-record export page in place of `verifyAuditExport`. */
export const NOT_A_RECORD_EXPORT: Readonly<Record<'bulk' | 'schema-chain', string>> = {
  bulk:
    'This is a page of GET /v1/audit-vault/export, the export across records, not one record\'s audit export, and verifyAuditExport reached no verdict on it. Verify the walk, every page from the first to the one whose nextCursor is null, with verifyBulkExport (agledger-verify reads the page files or their directory).',
  'schema-chain':
    'This is a page of GET /v1/audit-vault/schema-chain/export, a schema-registry chain, not a record\'s audit export, and verifyAuditExport reached no verdict on it. Verify the walk, every page from the first to the one whose nextCursor is null, with verifySchemaChainExport (agledger-verify reads the page files or their directory).',
};

/**
 * How a cross-record export's reader holds one chain it took from the pages:
 * the run of positions the pages carry, and what the entries' signed identity
 * is held to in place of the record id. Set by `bulk-export.ts` and
 * `schema-chain-export.ts` on the document they build for each chain, and
 * read by every run `verifyAuditExport` makes on that document, reruns
 * included.
 */
export interface ChainReading {
  slice?: { startPosition: number; previousHash: string | null; openEnd?: boolean };
  identity?: (entries: ReadonlyArray<unknown>) => { recordId: string; finding?: NonNullable<VerifyExportResult['brokenAt']> };
  /** What the walk adds to the anchor comparison: its judged-through time, the run it holds, its acknowledgements. */
  anchors?: ExportAnchorsWalkView;
  /** Capture the key registry of the outer run, for checks the walk makes outside any one chain. */
  keys?: (keys: KeyRegistry, signingSince: string | null) => void;
  /**
   * Signed checkpoints listed for the chain (GET /v1/audit-vault/checkpoints),
   * held to its entries; `report` receives how far the chain is held, once
   * per run, the outer run last.
   */
  listedCheckpoints?: {
    rows: ReadonlyArray<{ row: VaultCheckpointRow; source: string }>;
    view: ListedCheckpointView;
    report: (heldTo: ChainHeldTo) => void;
  };
  /**
   * The read time of the page each entry was served on, by index into
   * `entries` (RFC 3339, or null where nothing dates that page). A batched
   * entry with no inclusion proof is judged against its own page's read
   * time, in place of `exportMetadata.exportDate`.
   */
  entryReadTimes?: ReadonlyArray<string | null>;
}

const READINGS = new WeakMap<object, ChainReading>();

/**
 * The instant from which a batched entry with no proof, read at `readAt`, is
 * still waiting for its head: `readAt` less `BATCH_PENDING_GRACE_SECONDS`.
 * Null when `readAt` is not an RFC 3339 instant, or when the grace would carry
 * it before year 0000.
 */
function batchPendingSinceOf(readAt: unknown): string | null {
  const cutAt = typeof readAt === 'string' ? rfc3339Ms(readAt) : NaN;
  const graceStart = cutAt - BATCH_PENDING_GRACE_SECONDS * 1000;
  return Number.isNaN(cutAt) || graceStart < YEAR_ZERO_MS ? null : new Date(graceStart).toISOString();
}

/** `verifyAuditExport` on a document built for one chain of a cross-record export. Internal to this package. */
export function verifyExportChain(exportData: RecordAuditExportInput, options: VerifyExportOptions, reading: ChainReading): VerifyExportResult {
  READINGS.set(exportData, reading);
  return verifyAuditExport(exportData, options);
}

/**
 * Verify one record's `/audit-export` document offline.
 *
 * Throws `TypeError` when the document is not an export at all (no
 * `exportMetadata` object, or `entries` that is not an array), on a malformed
 * option, and on `distrustedKeys` without `trustAnchors`. A malformed entry
 * inside a well-formed document is a failure code on that entry, never a throw.
 */
export function verifyAuditExport(
  exportData: RecordAuditExportInput,
  given: VerifyExportOptions = {},
): VerifyExportResult {
  assertKnownOptions('verifyAuditExport', given, EXPORT_OPTIONS);
  // The `/v1/verification-keys` body as served, `{ data: [...] }`, is its array.
  const options: VerifyExportOptions = isKeysEnvelope(given.publicKeys) ? { ...given, publicKeys: given.publicKeys.data } : given;
  if (!isRecord(exportData) || !isRecord(exportData.exportMetadata)
    || (exportData.entries !== undefined && exportData.entries !== null && !Array.isArray(exportData.entries))) {
    throw new TypeError('Expected an /audit-export document: { exportMetadata: { recordId, ... }, entries: [...] }.');
  }
  const anchorDocuments = readAnchorDocumentsOption(options.anchorDocuments);
  if (options.exportDate !== undefined && (typeof options.exportDate !== 'string' || Number.isNaN(rfc3339Ms(options.exportDate)))) {
    throw new TypeError(`verifyAuditExport: exportDate must be an RFC 3339 instant such as 2026-12-04T10:00:00Z (got ${JSON.stringify(options.exportDate)}).`);
  }
  const suppliedSources = readAcknowledgementSources('verifyAuditExport', options.acknowledgements);
  const complianceRecords = options.complianceRecords !== undefined ? readComplianceRecords(options.complianceRecords) : undefined;
  const otherExport = auditVaultExportKind(exportData);
  if (otherExport !== null) throw new TypeError(NOT_A_RECORD_EXPORT[otherExport]);
  if ((options.trustAnchors === undefined || options.trustAnchors.length === 0)
    && options.distrustedKeys !== undefined && options.distrustedKeys.length > 0) {
    throw new TypeError('distrustedKeys act only inside the key-statement walk, which runs from trustAnchors; pass trustAnchors as well.');
  }
  assertNotPinnedAndDistrusted(options.trustAnchors, options.distrustedKeys);
  if (options.expectedEntryCount !== undefined
    && !(typeof options.expectedEntryCount === 'number' && Number.isInteger(options.expectedEntryCount) && options.expectedEntryCount >= 0)) {
    throw new TypeError(`verifyAuditExport: expectedEntryCount must be a non-negative integer (got ${JSON.stringify(options.expectedEntryCount)}).`);
  }
  // Caller-supplied keys are refused before the export is read, so a bad option
  // is reported as such whatever the input holds.
  const agentKeys =
    options.agentKeys !== undefined ? buildAgentKeyRegistry(options.agentKeys) : undefined;
  const federationKeys =
    options.federationKeys !== undefined ? buildFederationKeyRegistry(options.federationKeys) : undefined;
  const meta = exportData.exportMetadata;
  const entries = exportData.entries ?? [];

  if (meta.exportFormatVersion !== SUPPORTED_FORMAT_VERSION) {
    return earlyFailure(
      meta.recordId,
      entries.length,
      meta.exportFormatVersion === undefined || meta.exportFormatVersion === null || meta.exportFormatVersion === ''
        ? `The export states no exportFormatVersion (this verifier reads ${SUPPORTED_FORMAT_VERSION}).`
        : `Unsupported exportFormatVersion ${JSON.stringify(meta.exportFormatVersion)} (this verifier reads ${SUPPORTED_FORMAT_VERSION}).`,
    );
  }
  if (meta.canonicalization !== SUPPORTED_CANONICALIZATION) {
    return earlyFailure(
      meta.recordId,
      entries.length,
      meta.canonicalization === undefined || meta.canonicalization === null || meta.canonicalization === ''
        ? `The export states no canonicalization (only ${SUPPORTED_CANONICALIZATION} supported).`
        : `Unsupported canonicalization ${JSON.stringify(meta.canonicalization)} (only ${SUPPORTED_CANONICALIZATION} supported).`,
    );
  }

  const resolvedKeys = resolveKeys(exportData, options);
  let keys = buildKeyRegistry(resolvedKeys);
  // An empty trustAnchors is the same as none: no walk, keyTrust 'no_anchor'.
  const trust =
    options.trustAnchors !== undefined && options.trustAnchors.length > 0
      ? computeKeyTrust({
          keys: trustKeysOf(exportData, options),
          statements: trustStatementsOf(exportData, options),
          trustAnchors: options.trustAnchors,
          ...(options.distrustedKeys !== undefined ? { distrustedKeys: options.distrustedKeys } : {}),
        })
      : null;
  if (trust !== null) keys = applyKeyTrust(keys, trust);
  // When the install began signing, for CHAIN_ENTRY_UNSIGNED. The Server reads
  // it as min(activated_at) over its whole key registry, retired keys included,
  // and `signingKeyWindows` publishes that whole registry. So the instant is
  // taken over every key the verifier holds (with each key's window resolved
  // under the trust hierarchy in resolveKeys) plus every window the export
  // lists for a key it carries no public key for. Those windows are unsigned,
  // and deleting them would move the instant later or clear it, so when the
  // walk ran, every activation an anchored key's statements sign is taken as
  // well: the earliest of all of them stands, and neither source can make the
  // rule looser than the other. With no time anywhere (an older export, or
  // caller keys without activatedAt, no export windows and no walk), it is null
  // and only the signed-before half of the rule applies.
  const windowOnly = Object.entries(meta.signingKeyWindows ?? {})
    .filter(([keyId, window]) => !keys.has(keyId) && window !== null && typeof window === 'object')
    .map(([, window]) => window);
  const signedActivations = trust === null ? [] : [...trust.byDigest.values()].filter((k) => k.trusted);
  const signingSince = earliestKeyActivation([...resolvedKeys, ...windowOnly, ...signedActivations]);
  const walkReport = reportKeyTrust(keys, trust, meta.anchoredFrom ?? null);
  if (!isVerifyingAsIfHostComputed()) READINGS.get(exportData)?.keys?.(keys, signingSince);
  // An entry's `payload` and `entryType` are what the binding check and the
  // federation-wire check read. Once any entry carries them, or the caller
  // supplied federation keys, an entry without them is a check that cannot
  // run on it, which is a failure and not a skip.
  const carriesBinding = (raw: unknown): boolean => isRecord(raw) && (raw.payload !== undefined || raw.entryType !== undefined);
  const bindingExpected = options.federationKeys !== undefined || entries.some(carriesBinding);
  const entryReadTimes = READINGS.get(exportData)?.entryReadTimes;
  const normalized: NormalizedEntry[] = entries.map((raw, index) => {
    // An entry or integrity block that is not an object carries none of the
    // fields the walk reads, and fails CHAIN_MALFORMED_ENTRY there.
    const e: Partial<AuditExportEntryInput> = isRecord(raw) ? raw : {};
    const integrity: Partial<AuditExportEntryInput['integrity']> = isRecord(e.integrity) ? e.integrity : {};
    const base: NormalizedEntry = {
      scopeId: meta.recordId,
      chainPosition: e.chainPosition ?? e.position ?? -1,
      payloadHash: integrity.payloadHash as string,
      previousHash: integrity.previousHash as string | null,
      coseSign1: integrity.coseSign1 as string,
      signingKeyId: integrity.signingKeyId as string | null,
      createdAt: e.createdAt,
    };
    if (integrity.batch !== undefined && integrity.batch !== null) base.batch = integrity.batch;
    if (entryReadTimes !== undefined) base.batchPendingSince = batchPendingSinceOf(entryReadTimes[index] ?? null);
    // Binding-integrity: when the export carries the denormalized row `payload`
    // (Server 0.26 and later), cross-check it against the predicate decoded from the
    // signed bytes, the export's own verificationGuide step 4. The threat is
    // post-export tampering of the human-readable `payload`/`criteria` view: an
    // attacker rewrites `payload` and leaves `coseSign1` intact. The verifier
    // re-decodes the signed predicate and compares, catching the divergence
    // (CHAIN_PAYLOAD_BINDING_MISMATCH) regardless of how the server derived
    // `payload`. Older exports without `payload` stay `skipped_no_input`.
    if (e.payload !== undefined && e.entryType !== undefined) {
      base.binding = {
        recordId: e.recordId ?? null,
        entryType: e.entryType,
        payload: e.payload,
        extensionsProjected: true,
      };
    } else if (bindingExpected) {
      const missing = [e.payload === undefined ? 'payload' : null, e.entryType === undefined ? 'entryType' : null].filter((m) => m !== null).join(' and ');
      base.bindingRequired = {
        detail: `The entry carries no ${missing}, which the binding and federation-wire checks read: ${options.federationKeys !== undefined && !entries.some(carriesBinding) ? 'federationKeys were supplied' : 'other entries of this export carry it'}, so an entry without it cannot be checked.`,
        federationWire: options.federationKeys !== undefined,
      };
    }
    // An inlined evidence body is unsigned; it is re-bound to the hash the
    // entry signs, so a null or a non-object there fails rather than reading
    // as no body at all.
    if (e.evidence !== undefined && e.evidence !== null) base.inlinedEvidence = { value: e.evidence };
    // Actor attribution: the export's own guide tells an auditor that
    // `actorId`/`actorOwnerId` ARE the trustworthy attribution (only
    // actorDisplayName / actorOwnerType / humanReadableLabel are listed as
    // unsigned projections), so those columns are cross-checked against the
    // signed actor claim rather than displayed on trust. Any one of the three
    // present is enough to run the check on what is there.
    if (e.actorId !== undefined || e.actorOwnerId !== undefined || e.actorRole !== undefined) {
      base.actorAttribution = {
        actorId: e.actorId ?? null,
        actorRole: e.actorRole ?? null,
        actorOwnerId: e.actorOwnerId ?? null,
      };
    }
    // The synthesized flag is the marker that the export carries the OIDC
    // wire shape at all. Older exports omit it entirely; new exports always
    // include it (false/null/true). Setting `oidcActor` flips `oidc_actor`
    // to `applied` in the chain result; never `applied` for old exports.
    if (e.actorOidcSynthesized !== undefined) {
      base.oidcActor = {
        iss: e.actorOidcIss ?? null,
        sub: e.actorOidcSub ?? null,
        synthesized: e.actorOidcSynthesized ?? undefined,
      };
    }
    return base;
  });

  // Batch heads are verified under the same keys as the entries. An entry
  // with the batch marker and no proof is still waiting for its head only
  // when it was written within the Server's grace of the export being cut;
  // `exportDate` is the export's own word, so it can only excuse the last
  // entries of a chain, which then read `pending` and count as unsigned.
  const rawHeads: unknown = meta.batchHeads;
  const batchHeads = buildBatchHeadRegistry(Array.isArray(rawHeads) ? rawHeads.filter(isRecord) as unknown as BatchHeadInput[] : [], keys);
  const batchPendingSince = batchPendingSinceOf(meta.exportDate);

  // History seals: what an ML-DSA key signed over everything the classical
  // keys before it wrote. Judged against the walk; with no walk, or a walk
  // that trusts no ML-DSA key, no entry is held to one.
  const rawSeals: unknown = meta.historySeals;
  const sealRows = Array.isArray(rawSeals) ? rawSeals.filter(isRecord) : [];
  const historySeals = planHistorySeals(sealRows as unknown as HistorySealInput[], keys, trust);
  const historySealProofs = new Map<string, HistorySealProofInput | null>();
  for (const row of sealRows) {
    const id: unknown = row['id'];
    if (typeof id !== 'string') continue;
    const proof: unknown = row['proof'];
    historySealProofs.set(id.toLowerCase(), isRecord(proof) ? (proof as unknown as HistorySealProofInput) : null);
  }

  const reading = READINGS.get(exportData);
  const chain = verifyChain(normalized, keys, {
    ...(reading?.slice !== undefined ? { slice: reading.slice } : {}),
    batchHeads,
    batchPendingSince,
    historySeals,
    historySealProofs,
    requireKeyId: options.requireKeyId,
    requireSuppliedKeys: options.requireSuppliedKeys,
    agentKeys,
    federationKeys,
    allowAfterRetirement: options.allowAfterRetirement === true,
    signingSince,
  });
  // Under a walk every key a signature verifies against is anchored, so the
  // signed entries are the anchored signatures.
  const keyTrust = settleKeyTrust(walkReport, chain.signatureCoverage.signed);
  if (trust !== null && chain.optionalChecks.key_anchoring === 'skipped_no_input') {
    chain.optionalChecks.key_anchoring = 'not_checked';
  }
  // A finding on the key statements has no chain position; it is reported
  // at position 0, the place for findings that precede the walk.
  const registryFinding = keyTrust.findings[0];
  const count = statedEntryCount(meta, entries.length, options.expectedEntryCount);
  const identity = reading?.identity !== undefined ? reading.identity(entries) : signedRecordId(meta.recordId, entries);
  const checkpoint = verifyExportCheckpoint(meta.recordId, meta.checkpointEvidence, normalized, keys, signingSince);
  const receipts = verifyExportReceipts(
    normalized.map((n, i) => {
      const raw: unknown = entries[i];
      const integrity: unknown = isRecord(raw) ? raw.integrity : undefined;
      return { chainPosition: n.chainPosition, coseSign1: n.coseSign1, receipt: isRecord(integrity) ? integrity.receipt : undefined };
    }),
    keys,
  );
  const positions = normalized.map((n) => n.chainPosition);
  const coverage = verifyCheckpointCoverage(meta.checkpointEvidence, positions);
  const supplied = verifyRewindAcknowledgements(suppliedSources.map((s) => s.item), identity.recordId, keys, signingSince, true);
  const callerRead = options.exportDate !== undefined ? rfc3339Ms(options.exportDate) : null;
  if (callerRead !== null) assertReadAfterSigned(callerRead, options.exportDate as string, normalized, meta.checkpointEvidence);
  const walkView: ExportAnchorsWalkView | undefined = reading?.anchors !== undefined || supplied.acknowledgements.length > 0
    ? { judgedThroughIat: null, ...reading?.anchors, acknowledgements: [...(reading?.anchors?.acknowledgements ?? []), ...supplied.acknowledgements] }
    : undefined;
  const bucket = verifyExportAnchors(identity.recordId, meta.checkpointEvidence, normalized, anchorDocuments, keys, signingSince, walkView,
    callerRead !== null ? { judgedThroughIat: Math.floor(callerRead / 1000) - 1 } : undefined);
  const listed = reading?.listedCheckpoints !== undefined
    ? judgeListedCheckpoints(identity.recordId, reading.listedCheckpoints.rows, normalized, keys, signingSince, reading.listedCheckpoints.view)
    : null;
  const readTimeFinding = statedReadTimeFinding(meta, normalized);
  const attestation = verifyAttestations(
    identity.recordId,
    normalized.map((n, i) => {
      const raw: unknown = entries[i];
      const integrity: unknown = isRecord(raw) ? raw.integrity : undefined;
      return { chainPosition: n.chainPosition, coseSign1: n.coseSign1, contentBinding: isRecord(integrity) ? integrity.contentBinding : undefined };
    }),
    complianceRecords,
  );
  // Placed after every earlier export-level finding, so the break a result
  // names on an export without these inputs is unchanged.
  const evidenceFindings = [coverage.finding, readTimeFinding, ...supplied.findings, ...bucket.findings, ...attestation.findings, ...(listed?.findings ?? [])]
    .flatMap((f) => (f !== undefined ? [{ position: f.position, code: f.code, detail: f.detail }] : []));
  const firstBreak = chain.brokenAt
    ? { position: chain.brokenAt.position, code: chain.brokenAt.code, detail: chain.brokenAt.detail }
    : registryFinding
      ? { position: 0, code: registryFinding.code, detail: registryFinding.detail }
      : identity.finding ?? checkpoint.finding ?? count.finding ?? receipts.finding ?? evidenceFindings[0];

  const valid = chain.valid && keyTrust.findings.length === 0 && count.finding === undefined && identity.finding === undefined
    && checkpoint.finding === undefined && receipts.finding === undefined && evidenceFindings.length === 0;
  const failureCodes = [
    ...chain.entries.flatMap((r) => (r.failure !== undefined ? [r.failure.code] : [])),
    ...keyTrust.findings.map((f) => f.code),
    ...[identity.finding, checkpoint.finding, count.finding, receipts.finding].flatMap((f) => (f !== undefined ? [f.code] : [])),
    ...evidenceFindings.map((f) => f.code),
  ];
  // Every signature check that could not be computed: the failures that say
  // so, and the key statements the walk could not check (which are not
  // failures of their own; what they leave unreached is).
  const uncomputableCount = failureCodes.filter((c) => c === UNSUPPORTED).length + (trust?.statements.unverifiable ?? 0);
  const algorithms = uncomputableCount === 0 ? [] : uncomputableAlgorithms([
    ...[...keys.values()].map((k) => k.spkiBase64),
    ...trustKeysOf(exportData, options).map((k) => k.publicKey),
    ...(agentKeys?.values() ?? []),
    ...[...(federationKeys?.values() ?? [])].flatMap((list) => list.map((k) => k.publicKey)),
  ]);
  // Under a pin this host can compute, a key is trusted only through
  // signatures this host computed: the rerun assumes no key statement.
  const anchorKeys = (): string[] => [
    ...[...keys.values()].map((k) => k.spkiBase64),
    ...trustKeysOf(exportData, options).map((k) => k.publicKey),
  ];
  const computableAnchor = (): boolean => hasComputableAnchor(options.trustAnchors ?? [], anchorKeys());
  // A counterfactual rerun (see verifyAsIfHostComputed) reads only `valid`,
  // so it takes no verdict of its own and runs no rerun of its own.
  // The rerun's own result, when it ran: on a failed result its first break
  // is one the host's refusals do not explain, by construction.
  let rerun: VerifyExportResult | null = null;
  let pinUnmet = false;
  const baseVerdict: Verdict = isVerifyingAsIfHostComputed()
    ? (valid ? 'unanchored' : 'failed')
    : unverifiableVerdict(
      { valid, uncomputable: { count: uncomputableCount, algorithms }, passesIfComputed: () => {
        rerun = verifyAsIfHostComputed(() => verifyAuditExport(exportData, given), { statements: !computableAnchor() });
        if (rerun.valid) return true;
        // A pin that names no key here anchors nothing on any host. Where
        // every check computes, that reads `unanchored` when the input
        // passes without the pin (see verdictOf); where this host refused
        // checks, it reads `unverifiable` when the input would pass without
        // the pin had those checks verified. Nothing was refuted either way.
        // An input that passes on this host without the pin is `unanchored`
        // by verdictOf below, as on any host; this reading is for the one
        // that does not.
        const { trustAnchors: _pinned, distrustedKeys: _distrusted, ...unpinned } = given;
        pinUnmet = !computableAnchor() && pinReachesNoKey(rerun.keyTrust)
          && !verifyAuditExport(exportData, unpinned).valid
          && verifyAsIfHostComputed(() => verifyAuditExport(exportData, unpinned).valid);
        return pinUnmet;
      } },
      () => sealedVerdict(verdictOf({ valid, keyTrust }, () => {
        const { trustAnchors: _pinned, distrustedKeys: _distrusted, ...unpinned } = options;
        return verifyAuditExport(exportData, unpinned).valid;
      }, (trustAnchors) => verifyAuditExport(exportData, { ...options, trustAnchors }).valid), chain.historySeal),
    );
  const capped: VerdictCap[] = [...bucket.anchors.capped, ...(listed?.capped ?? [])].map((detail) => ({ reason: 'read_time_not_given' as const, detail }));
  const verdict = capVerdict(baseVerdict, capped);
  // After every rerun above, so the outer run's report is the last one given.
  if (listed !== null) reading?.listedCheckpoints?.report(listed.heldTo);
  const belowFloor = runtimeBelowFloor();
  const uncomputable: Uncomputable = {
    count: uncomputableCount,
    algorithms,
    consequences: verdict === 'unverifiable' ? [...new Set(failureCodes.filter((c) => c !== UNSUPPORTED))] : [],
    ...(verdict === 'unverifiable'
      ? computableAnchor()
        ? { assumed: 'data' as const }
        : { assumed: 'data-and-key-statements' as const, anchorAlgorithms: anchorAlgorithms(options.trustAnchors ?? [], anchorKeys()), ...(pinUnmet ? { pinUnmet: true as const } : {}) }
      : {}),
  };
  // On a failed result the break named is the first one that is not a check
  // this host or build could not compute; those are summed up in
  // `uncomputable`. Where this run found none, the rerun's first break names
  // what failed with the refused checks assumed; where neither did (a key of
  // a type this build cannot compute, which the input alone asserts), the
  // first of them stands.
  const rerunBreak = (rerun as VerifyExportResult | null)?.brokenAt;
  const brokenAt = verdict === 'failed' && firstBreak?.code === UNSUPPORTED
    ? firstRefutation(chain.entries, keyTrust.findings, [identity.finding, checkpoint.finding, count.finding, receipts.finding, ...evidenceFindings])
      ?? (rerunBreak !== undefined && rerunBreak.code !== UNSUPPORTED ? rerunBreak : undefined)
      ?? firstBreak
    : firstBreak;
  return {
    valid,
    totalEntries: chain.totalEntries,
    verifiedEntries: chain.verifiedEntries,
    brokenAt,
    entries: chain.entries.map((r) => ({
      position: r.position,
      valid: r.valid,
      code: r.failure?.code,
      detail: r.failure?.detail,
      signature: r.signature,
    })),
    recordId: identity.recordId,
    signatureCoverage: chain.signatureCoverage,
    optionalChecks: {
      ...chain.optionalChecks,
      entry_count: count.applied ? 'applied' : 'skipped_no_input',
      checkpoint_evidence: checkpoint.applicability,
      receipts: receipts.applicability,
      anchors: bucket.anchors.applicability,
      attestation_bodies: attestation.report.applicability,
    },
    keyProvenance: chain.keyProvenance,
    unsignedProjectionFields: exportData.verificationGuide?.unsignedFields ?? [],
    agentSignatures: chain.agentSignatures,
    federationWire: chain.federationWire,
    evidenceBinding: chain.evidenceBinding,
    historySeal: chain.historySeal,
    entryCount: count.entryCount,
    checkpointEvidence: checkpoint.report,
    receipts: receipts.counts,
    checkpointCoverage: coverage.report,
    acknowledgedRewinds: bucket.acknowledgedRewinds,
    anchors: bucket.anchors,
    suppliedAcknowledgements: supplied.report,
    capped,
    attestations: attestation.report,
    keyTrust,
    uncomputable,
    ...(belowFloor !== null ? { runtime: belowFloor } : {}),
    verdict,
  };
}

const UNSUPPORTED = 'CHAIN_UNSUPPORTED_ALGORITHM';

/**
 * The first failure that is not a signature check this host or build could not
 * compute: the first such entry, else the first such key-statement finding (at
 * position 0), else the first such export-level finding. Undefined when every
 * failure is one of those.
 */
function firstRefutation(
  entries: ReadonlyArray<{ position: number; failure?: { code: FailureCode; detail: string } }>,
  findings: ReadonlyArray<{ code: FailureCode; detail: string }>,
  others: ReadonlyArray<NonNullable<VerifyExportResult['brokenAt']> | undefined>,
): VerifyExportResult['brokenAt'] | undefined {
  const entry = entries.find((e) => e.failure !== undefined && e.failure.code !== UNSUPPORTED);
  if (entry?.failure !== undefined) return { position: entry.position, code: entry.failure.code, detail: entry.failure.detail };
  const finding = findings.find((f) => f.code !== UNSUPPORTED);
  if (finding !== undefined) return { position: 0, code: finding.code, detail: finding.detail };
  return others.find((f) => f !== undefined && f.code !== UNSUPPORTED);
}

/**
 * Hold the chain's length to the counts the export states. A chain that was
 * cut from the end still links and verifies entry by entry, so its length is
 * the only thing that shows the cut: against the latest checkpoint position
 * (a chain shorter than its checkpoint lost rows below it) and against the number of
 * entries the Server wrote. A count that is present and is not a non-negative
 * integer is refused rather than skipped.
 */
function statedEntryCount(
  meta: RecordAuditExportInput['exportMetadata'],
  held: number,
  supplied?: number,
): { entryCount: VerifyExportResult['entryCount']; applied: boolean; finding?: NonNullable<VerifyExportResult['brokenAt']> } {
  const read = (name: 'expectedEntries' | 'totalEntries'): number | null | 'malformed' => {
    const value: unknown = meta[name];
    if (value === undefined || value === null) return null;
    return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : 'malformed';
  };
  const expected = read('expectedEntries');
  const stated = read('totalEntries');
  const entryCount = {
    expectedEntries: expected === 'malformed' ? null : expected,
    statedEntries: stated === 'malformed' ? null : stated,
  };
  for (const [name, value] of [['expectedEntries', expected], ['totalEntries', stated]] as const) {
    if (value === 'malformed') {
      return {
        entryCount,
        applied: true,
        finding: { position: 0, code: 'UNSUPPORTED_FORMAT', detail: `exportMetadata.${name} is ${JSON.stringify(meta[name])}, not a non-negative integer or null, so the chain's length cannot be held to it.` },
      };
    }
  }
  if (supplied !== undefined && held !== supplied) {
    return {
      entryCount,
      applied: true,
      finding: {
        position: Math.min(held, supplied) + 1,
        code: 'CHAIN_POSITION_GAP',
        detail: `The export carries ${held} ${held === 1 ? 'entry' : 'entries'} and expectedEntryCount, supplied by the caller, is ${supplied}: ${held < supplied ? 'entries were removed from the end' : 'entries were added past the end'} of the chain.`,
      },
    };
  }
  if (entryCount.expectedEntries !== null && held < entryCount.expectedEntries) {
    return {
      entryCount,
      applied: true,
      finding: {
        position: entryCount.expectedEntries,
        code: 'CHECKPOINT_ROW_MISSING',
        detail: `The export states a signed checkpoint at position ${entryCount.expectedEntries} and carries ${held} ${held === 1 ? 'entry' : 'entries'}: the chain was cut below its checkpoint.`,
      },
    };
  }
  if (entryCount.statedEntries !== null && held < entryCount.statedEntries) {
    return {
      entryCount,
      applied: true,
      finding: {
        position: held + 1,
        code: 'CHAIN_POSITION_GAP',
        detail: `The export states ${entryCount.statedEntries} entries and carries ${held}: entries were removed from the end after the Server wrote it.`,
      },
    };
  }
  return { entryCount, applied: supplied !== undefined || entryCount.expectedEntries !== null || entryCount.statedEntries !== null };
}

/**
 * The record id the export is about, taken from what it signs. The id in
 * `exportMetadata` is unsigned, so it is held to the id each entry's signed
 * predicate names and to the entry's own `recordId` column: any disagreement,
 * among the entries or with the metadata, fails CHAIN_PAYLOAD_BINDING_MISMATCH,
 * and the id reported is the signed one, never the metadata's.
 */
export function signedRecordId(
  stated: unknown,
  entries: ReadonlyArray<unknown>,
): { recordId: string; finding?: NonNullable<VerifyExportResult['brokenAt']> } {
  const seen: Array<{ id: string; position: number; source: string }> = [];
  entries.forEach((raw, i) => {
    if (!isRecord(raw)) return;
    const position = typeof raw.chainPosition === 'number' ? raw.chainPosition : typeof raw.position === 'number' ? raw.position : i + 1;
    if (typeof raw.recordId === 'string') seen.push({ id: raw.recordId, position, source: 'its recordId column' });
    const integrity = raw.integrity;
    if (!isRecord(integrity) || typeof integrity.coseSign1 !== 'string') return;
    const parts = decodeCoseSign1(Buffer.from(integrity.coseSign1, 'base64'));
    const signed = parts === null ? null : decodePredicate(parts.payloadBstr)?.['record_id'];
    if (typeof signed === 'string') seen.push({ id: signed, position, source: 'its signed predicate' });
  });
  const statedId = typeof stated === 'string' ? stated : '';
  const first = seen.find((s) => s.source === 'its signed predicate') ?? seen[0];
  if (first === undefined) return { recordId: statedId };
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  const other = seen.find((s) => !same(s.id, first.id));
  if (other === undefined && same(statedId, first.id)) return { recordId: first.id };
  return {
    recordId: first.id,
    finding: {
      position: (other ?? first).position,
      code: 'CHAIN_PAYLOAD_BINDING_MISMATCH',
      detail: other !== undefined
        ? `The entries of this export name different records: ${first.id} (${first.source}) and ${other.id} (${other.source}).`
        : `The entries of this export are about record ${first.id} (${first.source}) and exportMetadata.recordId says ${JSON.stringify(stated)}: the unsigned metadata was edited.`,
    },
  };
}

/** The keys a document that carries none of its own is verified under: what `suppliedKeyContext` returns. */
export interface SuppliedKeyContext {
  /** The supplied keys, marked with the walk's verdict when `trustAnchors` were given. */
  keys: KeyRegistry;
  trust: KeyTrust | null;
  /** The earliest activation among the supplied keys and the keys the walk trusts (see `earliestKeyActivation`). */
  signingSince: string | null;
  /** The walk's report, before it is settled against the signatures that verified. */
  walkReport: KeyTrustReport;
  /** The SPKI of every supplied key, for the could-not-compute accounting. */
  publicKeys: string[];
}

/**
 * Resolve `publicKeys`, `trustAnchors` and `distrustedKeys` exactly as
 * `verifyAuditExport` does for an export that embeds no key of its own: the
 * same shapes accepted (the `/v1/verification-keys` body included), the same
 * `TypeError`s at the boundary, the same walk from the anchors over the
 * statements the supplied keys carry. Internal to this package: the read-log
 * reader verifies documents that carry no keys with it.
 */
export function suppliedKeyContext(
  fn: string,
  given: Pick<VerifyExportOptions, 'publicKeys' | 'trustAnchors' | 'distrustedKeys'>,
): SuppliedKeyContext {
  const options: VerifyExportOptions = isKeysEnvelope(given.publicKeys) ? { ...given, publicKeys: given.publicKeys.data } : { ...given };
  if ((options.trustAnchors === undefined || options.trustAnchors.length === 0)
    && options.distrustedKeys !== undefined && options.distrustedKeys.length > 0) {
    throw new TypeError(`${fn}: distrustedKeys act only inside the key-statement walk, which runs from trustAnchors; pass trustAnchors as well.`);
  }
  assertNotPinnedAndDistrusted(options.trustAnchors, options.distrustedKeys);
  // Refused here under the caller's own name, before the shared resolution reads them.
  normalizeSuppliedKeys(options.publicKeys, fn);
  const bare: RecordAuditExportInput = { exportMetadata: { recordId: '' }, entries: [] };
  const resolved = resolveKeys(bare, options);
  let keys = buildKeyRegistry(resolved);
  const trust = options.trustAnchors !== undefined && options.trustAnchors.length > 0
    ? computeKeyTrust({
        keys: trustKeysOf(bare, options),
        statements: trustStatementsOf(bare, options),
        trustAnchors: options.trustAnchors,
        ...(options.distrustedKeys !== undefined ? { distrustedKeys: options.distrustedKeys } : {}),
      })
    : null;
  if (trust !== null) keys = applyKeyTrust(keys, trust);
  const signedActivations = trust === null ? [] : [...trust.byDigest.values()].filter((k) => k.trusted);
  return {
    keys,
    trust,
    signingSince: earliestKeyActivation([...resolved, ...signedActivations]),
    walkReport: reportKeyTrust(keys, trust, null),
    publicKeys: resolved.map((k) => k.spkiBase64),
  };
}

const EXPORT_OPTIONS = ['publicKeys', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'distrustedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'expectedEntryCount', 'anchorDocuments', 'complianceRecords', 'exportDate', 'acknowledgements'] as const satisfies ReadonlyArray<keyof VerifyExportOptions>;

function isKeysEnvelope(value: VerifyExportOptions['publicKeys']): value is { data: ReadonlyArray<SuppliedKeyEntry> } {
  return isRecord(value) && Array.isArray(value.data);
}

/**
 * The keys the walk reads: the export's own, with the windows it lists as the
 * columns the drift check holds against the signed values, and the supplied
 * keys as key material only (the caller's catalogue is not the artifact).
 */
function trustKeysOf(exportData: RecordAuditExportInput, options: VerifyExportOptions): TrustKeyInput[] {
  const meta = exportData.exportMetadata;
  const out: TrustKeyInput[] = [];
  for (const [keyId, publicKey] of Object.entries(meta.signingPublicKeys ?? {})) {
    const window = meta.signingKeyWindows?.[keyId];
    out.push(
      window && typeof window === 'object'
        ? {
          keyId,
          publicKey,
          activatedAt: window.activatedAt,
          retiredAt: window.retiredAt,
          status: window.retiredAt === null ? 'active' : 'retired',
          ...(typeof window.distrustedFrom === 'string' ? { distrustedFrom: window.distrustedFrom } : {}),
        }
        : { keyId, publicKey },
    );
  }
  for (const k of normalizeSuppliedKeys(options.publicKeys) ?? []) {
    out.push({ keyId: k.keyId, publicKey: k.spkiBase64 });
  }
  return out;
}

/**
 * The export's key statements, plus any a supplied key carries (a
 * /v1/verification-keys `data[]`). A statement both carry is one row, which
 * the walk reads once by its id and write time. When one source publishes
 * write order and the other does not (an export and a key document from
 * Servers on either side of that change), a statement without a write time
 * that the other source carries with one is dropped as the same row; if any
 * other remains, the walk falls back to the signed order for all of them,
 * which `keyTrust.order` reports.
 */
function trustStatementsOf(exportData: RecordAuditExportInput, options: VerifyExportOptions): KeyStatementInput[] {
  const own = keyStatementsFromExport(exportData.exportMetadata.signingKeyStatements);
  if (!Array.isArray(options.publicKeys)) return own;
  const byKey: Record<string, PublishedKeyStatement[]> = {};
  for (const k of options.publicKeys as ReadonlyArray<SuppliedKeyEntry>) {
    if (k !== null && typeof k === 'object' && Array.isArray(k.statements)) byKey[k.keyId] = [...(byKey[k.keyId] ?? []), ...k.statements];
  }
  const supplied = statementsFromMap(Object.entries(byKey), 'signingKeyStatements', 'supplied:');
  const all = [...own, ...supplied];
  const timed = all.filter((s) => s.createdAt !== undefined);
  if (timed.length === 0 || timed.length === all.length) return all;
  const bytesOf = (s: KeyStatementInput) => s.cose.map((c) => (typeof c === 'string' ? c : Buffer.from(c).toString('base64'))).join('|');
  const timedBytes = new Set(timed.map(bytesOf));
  const rest = all.filter((s) => s.createdAt !== undefined || !timedBytes.has(bytesOf(s)));
  if (rest.every((s) => s.createdAt !== undefined)) return rest;
  return all.map(({ createdAt: _c, ...s }) => s);
}

/** The `anchorDocuments` option, held to its shape at the boundary. */
function readAnchorDocumentsOption(value: unknown): AnchorDocumentInput[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new TypeError('verifyAuditExport: anchorDocuments must be an array of { source, document, objectKey? }.');
  return value.map((d: unknown, i) => {
    if (!isRecord(d) || typeof d.source !== 'string' || !('document' in d) || (d.objectKey !== undefined && typeof d.objectKey !== 'string')) {
      throw new TypeError(`verifyAuditExport: anchorDocuments[${i}] is not { source: string, document: <parsed JSON>, objectKey?: string }.`);
    }
    return d as unknown as AnchorDocumentInput;
  });
}

/** The Server's margin under a read time: `anchorsJudgedThroughIat` is the whole second of `evidenceReadAt` less this. */
const ANCHOR_JUDGE_MARGIN_SECONDS = 1;

/** The signed iat of each entry and of the embedded checkpoint, in position order, where one decodes. */
function signedTimes(entries: ReadonlyArray<{ chainPosition: number; coseSign1: unknown }>, evidence: unknown): Array<{ what: string; position: number; iat: number }> {
  const out: Array<{ what: string; position: number; iat: number }> = [];
  for (const e of entries) {
    if (typeof e.coseSign1 !== 'string' || !Number.isSafeInteger(e.chainPosition)) continue;
    const iat = decodeSignedClaim(Buffer.from(e.coseSign1, 'base64'))?.iat;
    if (typeof iat === 'number' && Number.isFinite(iat)) out.push({ what: `the entry at position ${e.chainPosition}`, position: e.chainPosition, iat });
  }
  const cp = isRecord(evidence) && isRecord(evidence['checkpoint']) ? evidence['checkpoint'] : null;
  if (cp !== null && typeof cp['coseSign1'] === 'string' && Number.isSafeInteger(cp['chainPosition'])) {
    const iat = decodeSignedClaim(Buffer.from(cp['coseSign1'], 'base64'))?.iat;
    if (typeof iat === 'number' && Number.isFinite(iat)) out.push({ what: `the embedded checkpoint at position ${String(cp['chainPosition'])}`, position: cp['chainPosition'] as number, iat });
  }
  return out.sort((a, b) => a.position - b.position);
}

const isoOfIat = (iat: number): string => {
  const ms = iat * 1000;
  return Number.isFinite(ms) && Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : String(iat);
};

/**
 * Throw `TypeError` when the caller's read time is earlier than the signed
 * iat of an entry or of the embedded checkpoint: what the export holds was
 * signed after it, so it is not when the export was read. The iat is the
 * whole second, rounded down, so a read in that same second still holds.
 */
function assertReadAfterSigned(readMs: number, given: string, entries: ReadonlyArray<{ chainPosition: number; coseSign1: unknown }>, evidence: unknown): void {
  const late = signedTimes(entries, evidence).find((t) => t.iat * 1000 > readMs);
  if (late !== undefined) {
    throw new TypeError(`verifyAuditExport: exportDate ${given} is earlier than ${late.what}, signed at iat ${late.iat} (${isoOfIat(late.iat)}): the export was read after that. Give the time the export was read.`);
  }
}

/**
 * Hold the read times the export states about itself to the signed iat of
 * what it holds: `exportMetadata.exportDate` against every entry and the
 * embedded checkpoint; `checkpointEvidence.evidenceReadAt` and
 * `anchorsJudgedThroughIat` against the entries up to the block's
 * `lastEntryPosition` (the ones it read) and its checkpoint. A stated time
 * earlier than one of them is EXPORT_READ_TIME_INVALID at that entry.
 */
function statedReadTimeFinding(meta: RecordAuditExportInput['exportMetadata'], entries: ReadonlyArray<{ chainPosition: number; coseSign1: unknown }>): NonNullable<VerifyExportResult['brokenAt']> | undefined {
  const times = signedTimes(entries, meta.checkpointEvidence);
  if (times.length === 0) return undefined;
  const ev = isRecord(meta.checkpointEvidence) ? meta.checkpointEvidence : null;
  const lastRead = ev !== null && Number.isSafeInteger(ev['lastEntryPosition']) ? ev['lastEntryPosition'] as number : Infinity;
  const checks: Array<{ field: string; latestIat: number; scope: 'all' | 'block' }> = [];
  const exportMs = typeof meta.exportDate === 'string' ? rfc3339Ms(meta.exportDate) : NaN;
  if (!Number.isNaN(exportMs)) checks.push({ field: `exportMetadata.exportDate ${meta.exportDate}`, latestIat: Math.floor(exportMs / 1000), scope: 'all' });
  const readAt = ev !== null && typeof ev['evidenceReadAt'] === 'string' ? rfc3339Ms(ev['evidenceReadAt']) : NaN;
  if (!Number.isNaN(readAt)) checks.push({ field: `checkpointEvidence.evidenceReadAt ${String(ev?.['evidenceReadAt'])}`, latestIat: Math.floor(readAt / 1000), scope: 'block' });
  const judged = ev?.['anchorsJudgedThroughIat'];
  if (typeof judged === 'number' && Number.isSafeInteger(judged)) checks.push({ field: `checkpointEvidence.anchorsJudgedThroughIat ${judged}`, latestIat: judged + ANCHOR_JUDGE_MARGIN_SECONDS, scope: 'block' });
  for (const c of checks) {
    const late = times.find((t) => (c.scope === 'all' || t.position <= lastRead) && t.iat > c.latestIat);
    if (late !== undefined) {
      return {
        position: late.position,
        code: 'EXPORT_READ_TIME_INVALID',
        detail: `The export states ${c.field}, and ${late.what} is signed at iat ${late.iat} (${isoOfIat(late.iat)}), later: the stated read time was moved earlier than the read, which can set aside an anchor that shows a cut.`,
      };
    }
  }
  return undefined;
}

function earlyFailure(recordId: string, totalEntries: number, detail: string): VerifyExportResult {
  return {
    valid: false,
    totalEntries,
    verifiedEntries: 0,
    brokenAt: { position: 0, code: 'UNSUPPORTED_FORMAT', detail },
    entries: [{ position: 0, valid: false, code: 'UNSUPPORTED_FORMAT', detail }],
    recordId,
    signatureCoverage: { signed: 0, unsigned: 0, skipped: 0, total: totalEntries, pending: 0, batched: 0 },
    optionalChecks: {
      payload_binding: 'skipped_no_input',
      oidc_actor: 'skipped_no_input',
      actor_attribution: 'skipped_no_input',
      key_temporal: 'skipped_no_input',
      agent_signature: 'skipped_no_input',
      key_anchoring: 'skipped_no_input',
      federation_wire: 'skipped_no_input',
      evidence_binding: 'skipped_no_input',
      history_seal: 'skipped_no_input',
      entry_count: 'skipped_no_input',
      checkpoint_evidence: 'skipped_no_input',
      receipts: 'skipped_no_input',
      anchors: 'skipped_no_input',
      attestation_bodies: 'skipped_no_input',
    },
    keyProvenance: { supplied: 0, embedded: 0 },
    unsignedProjectionFields: [],
    agentSignatures: { present: 0, verified: 0 },
    federationWire: { present: 0, verified: 0, failed: 0, afterRetirement: 0 },
    evidenceBinding: { present: 0, verified: 0, clientHashed: 0, failed: 0 },
    historySeal: { sealed: 0, unsealed: 0, unsealedKeys: [] },
    entryCount: { expectedEntries: null, statedEntries: null },
    checkpointEvidence: { position: null, state: 'absent' },
    receipts: { present: 0, verified: 0 },
    checkpointCoverage: { applicability: 'skipped_no_input', checked: [] },
    acknowledgedRewinds: { applicability: 'skipped_no_input', present: 0, verified: 0, items: [], linkChecked: false },
    anchors: { applicability: 'skipped_no_input', chainKey: recordId, judgedThroughIat: null, verdicts: [], counts: { agree: 0, disagree: 0, accounted: 0, notComparable: 0 }, findings: [], capped: [], embeddedCheckpoint: null },
    suppliedAcknowledgements: { applicability: 'skipped_no_input', present: 0, verified: 0, items: [], linkChecked: false },
    capped: [],
    attestations: { applicability: 'skipped_no_input', entries: [], otherRecords: [] },
    keyTrust: reportKeyTrust(new Map(), null, null),
    uncomputable: { count: 0, algorithms: [], consequences: [] },
    verdict: 'failed',
  };
}

function resolveKeys(
  exportData: RecordAuditExportInput,
  options: VerifyExportOptions,
): VerificationKey[] {
  const byId = new Map<string, VerificationKey>();
  const meta = exportData.exportMetadata;
  if (meta.signingPublicKeys) {
    for (const [keyId, spkiBase64] of Object.entries(meta.signingPublicKeys)) {
      byId.set(keyId, { keyId, spkiBase64, source: 'embedded' });
    }
  }
  // Supplied keys override embedded keys of the same id, but inherit the
  // previously-seen activation/retirement window if the supplied entry didn't
  // carry its own.
  const supplied = normalizeSuppliedKeys(options.publicKeys);
  if (supplied) {
    for (const entry of supplied) {
      const existing = byId.get(entry.keyId);
      const activatedAt = entry.activatedAt ?? existing?.activatedAt;
      const retiredAt = entry.retiredAt !== undefined ? entry.retiredAt : existing?.retiredAt;
      byId.set(entry.keyId, {
        keyId: entry.keyId,
        spkiBase64: entry.spkiBase64,
        source: 'supplied',
        ...(activatedAt !== undefined ? { activatedAt } : {}),
        ...(retiredAt !== undefined ? { retiredAt } : {}),
      });
    }
  }
  // Attach activation/retirement windows from exportMetadata (Server 0.26 and later).
  // Older exports omit signingKeyWindows; keys stay without a window and
  // verifyChain reports `key_temporal` as `skipped_no_input`.
  const windows = meta.signingKeyWindows;
  if (windows) {
    for (const [keyId, window] of Object.entries(windows)) {
      const existing = byId.get(keyId);
      if (!existing || !isRecord(window)) continue;
      // Trust hierarchy on the temporal axis: when the caller supplied this
      // key AND brought their own activation/retirement window, the export's
      // (untrusted) signingKeyWindows MUST NOT overwrite it. A compromised
      // export could otherwise hide a retirement by setting retiredAt:null.
      // When the caller did not carry a window, we fall through to the
      // export's. With trustAnchors, an anchored key's window is the one its
      // statements sign, whichever of these it carried.
      const suppliedCarriesWindow =
        existing.source === 'supplied' &&
        (existing.activatedAt !== undefined || existing.retiredAt !== undefined);
      if (suppliedCarriesWindow) continue;
      byId.set(keyId, {
        ...existing,
        activatedAt: window.activatedAt,
        retiredAt: window.retiredAt,
      });
    }
  }
  return [...byId.values()];
}

interface NormalizedSuppliedEntry {
  keyId: string;
  spkiBase64: string;
  activatedAt?: string;
  retiredAt?: string | null;
}

/**
 * Normalize `options.publicKeys` into a uniform array of entries, or throw
 * `TypeError` at the boundary if the shape is wrong. Fail-closed by design:
 * a key argument that silently falls back to embedded keys would lie about
 * which keys the verdict rests on.
 *
 * Accepts:
 *   - `Record<keyId, base64SpkiDer>`: compact map (string-keyed object whose
 *     values are all strings)
 *   - `SuppliedKeyEntry[]`: natural SDK shape from `verificationKeys.list()`,
 *     or COSE_KeySet shape from `/.well-known/scitt-keys`
 *
 * Returns `null` when no keys were supplied; otherwise an array of normalized
 * entries ready to merge into the registry.
 */
function normalizeSuppliedKeys(
  publicKeys: VerifyExportOptions['publicKeys'],
  fn = 'verifyAuditExport',
): NormalizedSuppliedEntry[] | null {
  if (publicKeys === undefined || publicKeys === null) return null;

  if (Array.isArray(publicKeys)) {
    return publicKeys.map((entry, i) => {
      if (entry === null || typeof entry !== 'object') {
        throw new TypeError(
          `${fn}: publicKeys[${i}] is not an object (got ${typeof entry}). ` +
            `Expected { keyId, publicKey } entries, e.g. the .data[] from client.verificationKeys.list().`,
        );
      }
      const keyId = (entry as { keyId?: unknown }).keyId;
      const publicKey = (entry as { publicKey?: unknown }).publicKey;
      if (typeof keyId !== 'string' || typeof publicKey !== 'string') {
        throw new TypeError(
          `${fn}: publicKeys[${i}] is missing required string fields { keyId, publicKey } ` +
            `(got keyId=${typeof keyId}, publicKey=${typeof publicKey}). ` +
            `Expected the SDK VerificationKey shape: publicKey must be SPKI DER base64.`,
        );
      }
      const out: NormalizedSuppliedEntry = { keyId, spkiBase64: publicKey };
      const activatedAt = (entry as { activatedAt?: unknown }).activatedAt;
      const retiredAt = (entry as { retiredAt?: unknown }).retiredAt;
      // A window the caller supplies is held to RFC 3339, as distrustedKeys
      // is: one that is not would be read by the host's clock or not at all.
      for (const [edge, value] of [['activatedAt', activatedAt], ['retiredAt', retiredAt]] as const) {
        if (value !== undefined && value !== null && (typeof value !== 'string' || Number.isNaN(instantMs(value)))) {
          throw new TypeError(
            `${fn}: publicKeys[${i}] (key ${keyId}) has ${edge} ${JSON.stringify(value)}, which is not an RFC 3339 instant ` +
              '(2026-09-01T00:00:00.000Z: a T, an offset or Z, a real calendar date).',
          );
        }
      }
      if (typeof activatedAt === 'string') out.activatedAt = activatedAt;
      if (retiredAt === null || typeof retiredAt === 'string') out.retiredAt = retiredAt;
      return out;
    });
  }

  if (typeof publicKeys !== 'object') {
    throw new TypeError(
      `${fn}: publicKeys must be a Record<keyId, base64SpkiDer> or an array of ` +
        `{ keyId, publicKey } entries (got ${typeof publicKeys}).`,
    );
  }

  const entries: NormalizedSuppliedEntry[] = [];
  for (const [keyId, value] of Object.entries(publicKeys)) {
    if (typeof value !== 'string') {
      throw new TypeError(
        `${fn}: publicKeys["${keyId}"] is not a base64 string (got ${typeof value}). ` +
          `If you passed the .data[] from client.verificationKeys.list(), pass it as an array, ` +
          `not via Object.fromEntries on the raw list.`,
      );
    }
    entries.push({ keyId, spkiBase64: value });
  }
  return entries;
}
