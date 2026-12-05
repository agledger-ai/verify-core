/**
 * Holding a chain to the anchor bucket: the documents the Server writes under
 * `vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`, one per
 * checkpoint it anchors, and the acknowledgements of lost history (signed
 * RESTORE_EPOCH entries on the platform-ops chain) that account for an anchor
 * the chain no longer matches.
 *
 * Only the signed `coseSign1` inside a document is evidence. A document is
 * kept when that envelope verifies as a vault checkpoint of the chain under a
 * published key, at a signed `iat` inside the key's window; every other
 * object is reported as not comparable and is evidence of nothing. A kept
 * document at position P is compared with the chain: P above the last entry
 * is a cut, a signed tip that is not the entry's payloadHash at P is a
 * rewrite, and two kept documents at one position over different tips are a
 * fork. Each is accounted for, and is lost history an operator declared, when
 * an acknowledgement that verifies lists `{ recordId: chainKey, lo, hi }` in
 * its signed `coveredFindings` with lo < P <= hi and lo at or below the last
 * entry, and was signed after the anchor.
 */
import { distrustAccounts, placeInKeyWindow, writtenWhileSigning, type CheckApplicability, type KeyRegistry, type KeyWindowPlacement, type VerificationKey } from './chain.js';
import { decodeSignedClaim, UNSIGNED_KID, uuidSubjectDigest, type SignedClaim } from './claim.js';
import type { FailureCode } from './failures.js';
import { PLATFORM_OPS_CHAIN_KEY } from './history-seal.js';
import { entryRun, isVerifyingAsIfHostComputed, sha256Hex, sha256HexString, uncomputableAlgorithm, verifyCoseSign1 } from './primitives.js';

/** The `version` of the anchor documents a Server writes. Version 1 carried a raw signature and no COSE envelope, and no Server reads it. */
export const ANCHOR_DOCUMENT_VERSION = 2;

/** The in-toto `predicateType` of a vault checkpoint. */
export const VAULT_CHECKPOINT_PREDICATE_TYPE = 'https://agledger.ai/predicates/vault-checkpoint/v1';

/**
 * How far a signed `iat` may sit outside its key's window at each edge and
 * still be inside it: the Server's allowance for clock skew between hosts.
 */
export const KEY_WINDOW_CLOCK_SKEW_SECONDS = 300;

/** One anchor document as read from the bucket or a copy of it. */
export interface AnchorDocumentInput {
  /** Where it was read from (a file path or bucket key), named in every verdict. */
  source: string;
  /** The parsed JSON. Anything that is not an anchor document is reported as not comparable. */
  document: unknown;
  /**
   * The bucket key it was stored under, when known
   * (`vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`). The
   * document's own instanceId, recordId and chainPosition must name it, as
   * the Server requires of every object it reads under a key.
   */
  objectKey?: string;
}

/** The chain an anchor is compared with. */
export interface AnchorChainView {
  /** The uuid the checkpoints sign as subject: the record id, a schema chain's checkpoint key, or the platform-ops key. */
  chainKey: string;
  /** The entries held, by chain position; at least every position an anchor names that the chain holds. */
  entries: ReadonlyArray<{ chainPosition: number; payloadHash: unknown }>;
  /** The last chain position held, or null when none is. */
  lastEntryPosition: number | null;
  /**
   * The latest signed `iat` (whole seconds) an anchor may carry and be judged:
   * an export's `anchorsJudgedThroughIat`, or a dump's read time less one
   * second. Null when no read time is known: an anchor at or below the last
   * entry is still judged (the entry at its position was read), and one above
   * it is reported as not comparable.
   */
  judgedThroughIat: number | null;
  /**
   * Whether `judgedThroughIat` comes from a read time the caller gave. A read
   * time the artifact states about itself is unsigned, and moving it earlier
   * would set aside an anchor that shows a cut, so an anchor above the last
   * entry held that is set aside on the artifact's own read time (or with no
   * read time at all) is listed in `capped`: the verdict reads at best
   * `unanchored` until the caller gives the time it read the artifact.
   */
  readTimeGiven?: boolean;
  /** The checkpoint envelopes the artifact carries for this chain, so an anchor holding the same bytes reads `same_bytes`. */
  checkpoints?: ReadonlyArray<{ chainPosition: number; coseSign1Sha256: string }>;
  /**
   * Set when the artifact holds a run of the chain rather than the chain
   * from its first entry to its tip, as a page walk can. An anchor below
   * `firstHeld` or above `lastHeld` (each set only when that end of the run
   * is not the chain's own) is judged at no position and reads
   * `chain_held_in_part`, with `reason` saying why the run ends there. Two
   * anchors of one position over different tips are still a fork.
   */
  heldInPart?: { firstHeld?: number; lastHeld?: number; reason: string };
}

/** One `{ recordId, lo, hi, finding }` an acknowledgement signs. */
export interface CoveredFinding {
  recordId: string;
  lo: number;
  hi: number;
  finding: string;
}

/**
 * A RESTORE_EPOCH acknowledgement of lost history, read from its signed
 * envelope. `verified`: its signature verified under an anchored key inside
 * that key's window. `uncomputable`: this host refused the check, so it
 * accounts for nothing here and a cut it would cover is could-not-compute.
 */
export interface RewindAcknowledgement {
  entryId: string | null;
  /** Its position on the platform-ops chain. */
  chainPosition: number;
  state: 'verified' | 'uncomputable';
  /** The signed `iat`, whole seconds. */
  iat: number;
  /** The signed `predicate.payload.coveredFindings`. */
  coveredFindings: readonly CoveredFinding[];
  /** Whether its link in the platform-ops chain was checked (a dump of that chain), or only its own envelope (an export). */
  linkChecked: boolean;
}

/** The disagreements an anchor can show. */
export type AnchorDisagreementCode = 'ANCHOR_CHAIN_CUT' | 'ANCHOR_CHAIN_REWRITTEN' | 'ANCHOR_FORK';

/**
 * Why a document was not compared.
 * - `not_an_anchor_document`: not the shape the Server writes.
 * - `unsupported_document_version`: a version other than 2 (version 1 carried no COSE envelope).
 * - `scitt_head_document`: a SCITT tree-head anchor, which commits to an org's SCITT log, not to a chain.
 * - `key_mismatch`: its instanceId, recordId or chainPosition do not name the key it was stored under.
 * - `not_a_checkpoint`: its envelope does not decode as a vault checkpoint whose count, range and position agree.
 * - `other_chain`: a checkpoint of another chain.
 * - `unsigned_checkpoint`: the envelope carries the unsigned kid; anyone who can read the tip can make one.
 * - `key_unknown`: its kid names no published key.
 * - `key_unanchored`: its key is not linked to a trust anchor.
 * - `key_distrusted`: signed by a key a distrusted-key entry sets aside at its signed iat.
 * - `signature_invalid`: its signature does not verify.
 * - `unsupported_algorithm`: this host refused to compute its signature; `ifVerified` says what it would show.
 * - `outside_key_window`: its signed iat is outside its key's window.
 * - `signed_after_read`: signed after the read time, so it may cover entries written since.
 * - `no_read_time`: above the last entry, and no read time is known to tell a cut from growth.
 * - `chain_not_held`: a checkpoint of a chain the artifact does not hold (an org-scoped dump).
 * - `chain_held_in_part`: a checkpoint of a position outside the run of the chain the artifact holds (a page walk that holds the chain in part).
 */
export type AnchorNotComparableReason =
  | 'not_an_anchor_document'
  | 'unsupported_document_version'
  | 'scitt_head_document'
  | 'key_mismatch'
  | 'not_a_checkpoint'
  | 'other_chain'
  | 'unsigned_checkpoint'
  | 'key_unknown'
  | 'key_unanchored'
  | 'key_distrusted'
  | 'signature_invalid'
  | 'unsupported_algorithm'
  | 'outside_key_window'
  | 'signed_after_read'
  | 'no_read_time'
  | 'chain_not_held'
  | 'chain_held_in_part';

interface AnchorVerdictBase {
  source: string;
  objectKey?: string;
  /** The position the document's signed claim names, or null when none could be read. */
  position: number | null;
  /** The signed `iat`, or null when none could be read. */
  iat: number | null;
  /** The signed kid, or null when none could be read. */
  keyId: string | null;
  detail: string;
  /**
   * The document's unsigned fields (recordId, chainPosition, payloadHash,
   * signingKeyId) that say something other than its signed claim. The signed
   * claim is what was compared; these are listed, never judged.
   */
  unsignedDisagreements: string[];
}

/** What one anchor document showed against the chain. */
export type AnchorVerdict =
  | (AnchorVerdictBase & { kind: 'agree'; how: 'same_bytes' | 'same_tip' })
  | (AnchorVerdictBase & {
    kind: 'disagree';
    code: AnchorDisagreementCode;
    /** An acknowledgement that would account for it, whose signature this host refused to compute. */
    acknowledgementUncomputable?: { entryId: string | null; chainPosition: number };
  })
  | (AnchorVerdictBase & {
    kind: 'accounted';
    code: AnchorDisagreementCode;
    acknowledgement: { entryId: string | null; chainPosition: number; linkChecked: boolean };
  })
  | (AnchorVerdictBase & { kind: 'not_comparable'; reason: AnchorNotComparableReason; ifVerified?: 'agree' | AnchorDisagreementCode });

/** A failure the comparison puts on the result. */
export interface AnchorFinding {
  position: number;
  code: FailureCode;
  detail: string;
}

/** What {@link compareCheckpointAnchors} found. */
export interface AnchorComparison {
  /** `skipped_no_input` with no documents, `applied` once one was compared, `not_checked` when none could be. */
  applicability: CheckApplicability;
  chainKey: string;
  judgedThroughIat: number | null;
  verdicts: AnchorVerdict[];
  counts: { agree: number; disagree: number; accounted: number; notComparable: number };
  /**
   * The failures: each unaccounted disagreement (ANCHOR_CHAIN_CUT,
   * ANCHOR_CHAIN_REWRITTEN, ANCHOR_FORK), and CHAIN_UNSUPPORTED_ALGORITHM for
   * each anchor or acknowledgement this host could not compute that the
   * comparison needed.
   */
  findings: AnchorFinding[];
  /**
   * One sentence for each anchor whose checkpoint verifies, signs a position
   * above the last entry held, and was set aside on no read time or on a read
   * time the caller did not give (`AnchorChainView.readTimeGiven`). Such an
   * anchor is either growth after the read or a cut, and only the caller's
   * read time tells which, so a result with any reads at best `unanchored`.
   */
  capped: string[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OBJECT_KEY = /^vault-anchors\/([^/]+)\/([^/]+)\/(\d+)\.json$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** The ISO instant of a signed `iat`, or null when it is not a time a Date holds. */
function iatInstant(iat: number): string | null {
  const ms = iat * 1000;
  return Number.isFinite(ms) && Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : null;
}

/**
 * Place an envelope in its key's window by its signed `iat` (whole seconds),
 * allowing {@link KEY_WINDOW_CLOCK_SKEW_SECONDS} at the activation and
 * retirement edges as the Server's offline procedure does. A distrust cutoff
 * is held without the allowance: what a distrusted key signed at or after it
 * counts for nothing.
 */
export function placeSignedIat(key: VerificationKey, iat: number, what: string): KeyWindowPlacement {
  const at = iatInstant(iat);
  if (at === null) return { placement: 'unplaceable', detail: `${what} signs iat ${iat}, which is not a time, so it cannot be placed inside key ${key.keyId}'s window.` };
  const widen = (edge: string | null | undefined, by: number): string | null | undefined => {
    if (typeof edge !== 'string') return edge;
    const ms = Date.parse(edge);
    return Number.isNaN(ms) ? edge : new Date(ms + by * 1000).toISOString();
  };
  const widened: VerificationKey = {
    ...key,
    ...(key.activatedAt !== undefined ? { activatedAt: widen(key.activatedAt, -KEY_WINDOW_CLOCK_SKEW_SECONDS) as string } : {}),
    ...(key.retiredAt !== undefined ? { retiredAt: widen(key.retiredAt, KEY_WINDOW_CLOCK_SKEW_SECONDS) } : {}),
  };
  const placed = placeInKeyWindow(widened, at, what);
  if (placed.placement === 'not-yet-active') {
    return { placement: 'not-yet-active', detail: `${what} signs iat ${at}, more than ${KEY_WINDOW_CLOCK_SKEW_SECONDS} seconds before key ${key.keyId} was activated (${String(key.activatedAt)}).` };
  }
  if (placed.placement === 'expired') {
    return typeof key.distrustCutoff === 'string' && Date.parse(at) > Date.parse(key.distrustCutoff)
      ? { placement: 'expired', detail: `${what} signs iat ${at}, after ${key.distrustCutoff}, the instant distrustedKeys gives for key ${key.keyId}.` }
      : { placement: 'expired', detail: `${what} signs iat ${at}, more than ${KEY_WINDOW_CLOCK_SKEW_SECONDS} seconds after key ${key.keyId} was retired (${String(key.retiredAt)}).` };
  }
  return placed;
}

/** Whether this host refused to compute signatures under `key`: its algorithm, or the only statement linking it to an anchor. */
function refusedByHost(key: VerificationKey): boolean {
  return key.trust === 'undecided' || uncomputableAlgorithm(key.spkiBase64)?.cause === 'host';
}

/** A document's fields once read: everything the comparison needs from it. */
interface ReadDocument {
  input: AnchorDocumentInput;
  claim: SignedClaim;
  bytes: Uint8Array;
  tip: string;
  unsignedDisagreements: string[];
}

type ReadOutcome =
  | { ok: true; doc: ReadDocument }
  | { ok: false; reason: AnchorNotComparableReason; detail: string; claim: SignedClaim | null };

/**
 * Read one document as far as no key is needed: its shape, its key, its
 * envelope as a vault checkpoint, and the claim's own consistency.
 */
function readDocument(input: AnchorDocumentInput): ReadOutcome {
  const doc = input.document;
  const fail = (reason: AnchorNotComparableReason, detail: string, claim: SignedClaim | null = null): ReadOutcome => ({ ok: false, reason, detail, claim });
  if (!isRecord(doc)) return fail('not_an_anchor_document', 'not a JSON object');
  if (doc['kind'] === 'scitt-tree-head') {
    return fail('scitt_head_document', 'a SCITT tree-head anchor: it commits to an org\'s SCITT log at a tree size, not to a chain position');
  }
  if (doc['version'] !== ANCHOR_DOCUMENT_VERSION) {
    return doc['version'] === 1
      ? fail('unsupported_document_version', 'an anchor document of version 1, which carries a raw signature and no COSE_Sign1 envelope; no current Server reads one')
      : fail(Number.isInteger(doc['version']) ? 'unsupported_document_version' : 'not_an_anchor_document', `version ${JSON.stringify(doc['version'] ?? null)} is not ${ANCHOR_DOCUMENT_VERSION}`);
  }
  const shapeOk = typeof doc['instanceId'] === 'string'
    && typeof doc['recordId'] === 'string'
    && Number.isInteger(doc['chainPosition'])
    && typeof doc['payloadHash'] === 'string'
    && typeof doc['coseSign1'] === 'string'
    && (doc['signingKeyId'] === null || typeof doc['signingKeyId'] === 'string')
    && typeof doc['anchoredAt'] === 'string';
  if (!shapeOk) {
    return fail('not_an_anchor_document', 'not the anchor document shape { version, instanceId, recordId, chainPosition, payloadHash, coseSign1, signingKeyId, anchoredAt }');
  }
  if (input.objectKey !== undefined) {
    const m = OBJECT_KEY.exec(input.objectKey);
    if (m === null || m[1] !== doc['instanceId'] || m[2] !== doc['recordId'] || Number(m[3]) !== doc['chainPosition']) {
      return fail('key_mismatch', `its instanceId, recordId and chainPosition do not name the key it was stored under (${input.objectKey}), so it is no anchor of that position`);
    }
  }
  const bytes = Buffer.from(doc['coseSign1'] as string, 'base64');
  const claim = decodeSignedClaim(bytes);
  if (claim === null) return fail('not_a_checkpoint', 'its coseSign1 does not decode as a signed AGLedger claim');
  if (claim.predicateType !== VAULT_CHECKPOINT_PREDICATE_TYPE) {
    return fail('not_a_checkpoint', `its envelope is a ${claim.predicateType} statement, not a vault checkpoint`, claim);
  }
  const p = claim.predicate;
  const range = isRecord(p['range']) ? p['range'] : {};
  const tipRaw = p['chain_tip_hash'];
  const tip = typeof tipRaw === 'string' && tipRaw.startsWith('sha256:') ? tipRaw.slice('sha256:'.length) : '';
  if (!Number.isSafeInteger(claim.position) || claim.position < 1 || p['count'] !== claim.position
    || range['start'] !== 1 || range['end'] !== claim.position || !HEX64.test(tip)) {
    return fail('not_a_checkpoint', `its signed claim does not name one position: chain position ${claim.position}, count ${JSON.stringify(p['count'] ?? null)}, range ${JSON.stringify(p['range'] ?? null)}, chain_tip_hash ${JSON.stringify(tipRaw ?? null)}`, claim);
  }
  const unsigned: string[] = [];
  if (typeof doc['recordId'] === 'string' && doc['recordId'].toLowerCase() !== claim.sub.toLowerCase()) unsigned.push(`recordId ${JSON.stringify(doc['recordId'])} where the checkpoint signs ${claim.sub}`);
  if (doc['chainPosition'] !== claim.position) unsigned.push(`chainPosition ${String(doc['chainPosition'])} where the checkpoint signs ${claim.position}`);
  if (doc['payloadHash'] !== tip) unsigned.push(`payloadHash ${JSON.stringify(doc['payloadHash'])} where the checkpoint signs sha256:${tip}`);
  if ((doc['signingKeyId'] ?? UNSIGNED_KID) !== claim.kid) unsigned.push(`signingKeyId ${JSON.stringify(doc['signingKeyId'])} where the envelope signs kid ${claim.kid}`);
  return { ok: true, doc: { input, claim, bytes, tip, unsignedDisagreements: unsigned } };
}

/**
 * The chain key an anchor document's checkpoint signs (`cwt.sub`, lowercase),
 * or null when the document is not a version 2 anchor document whose envelope
 * decodes as a vault checkpoint. For sorting documents by chain before
 * {@link compareCheckpointAnchors}, which holds each to its chain's subject
 * digest.
 */
export function anchorDocumentChainKey(input: AnchorDocumentInput): string | null {
  const read = readDocument(input);
  return read.ok ? read.doc.claim.sub.toLowerCase() : null;
}

/** The signed `iat` of an anchor document's checkpoint, or null when it does not read. */
export function anchorDocumentIat(input: AnchorDocumentInput): number | null {
  const read = readDocument(input);
  return read.ok ? read.doc.claim.iat : null;
}

/**
 * The verdict on a document {@link readDocument} could not read, for a
 * caller sorting documents by chain before the comparison.
 */
export function unreadableAnchorVerdict(input: AnchorDocumentInput): AnchorVerdict | null {
  const read = readDocument(input);
  if (read.ok) return null;
  return {
    kind: 'not_comparable',
    reason: read.reason,
    source: input.source,
    ...(input.objectKey !== undefined ? { objectKey: input.objectKey } : {}),
    position: read.claim?.position ?? null,
    iat: read.claim?.iat ?? null,
    keyId: read.claim?.kid ?? null,
    detail: `${input.source}: ${read.detail}.`,
    unsignedDisagreements: [],
  };
}

/** Where a kept document stands once its envelope was judged against the keys. */
type Judged =
  | { state: 'kept'; doc: ReadDocument }
  | { state: 'refused'; doc: ReadDocument; key: VerificationKey }
  | { state: 'dropped'; doc: ReadDocument; reason: AnchorNotComparableReason; detail: string };

function judgeEnvelope(doc: ReadDocument, keys: KeyRegistry): Judged {
  const { claim } = doc;
  const drop = (reason: AnchorNotComparableReason, detail: string): Judged => ({ state: 'dropped', doc, reason, detail });
  if (claim.kid === UNSIGNED_KID) {
    return drop('unsigned_checkpoint', 'its checkpoint is unsigned, which anyone who can read the chain tip can make');
  }
  const key = keys.get(claim.kid);
  if (key === undefined) return drop('key_unknown', `its kid ${claim.kid} names no published key`);
  const distrusted = distrustAccounts(key, iatInstant(claim.iat));
  if (key.trust === 'unanchored' && !distrusted) {
    return drop('key_unanchored', `key ${key.keyId} is not linked by signed key statements to a trust anchor`);
  }
  // Signature shape, header alg and the key window need no computation, so
  // they read the same on every host and run before the host is asked.
  const outcome = verifyCoseSign1(doc.bytes, key.spkiBase64);
  if (outcome !== 'ok' && outcome !== 'unsupported-key-algorithm') {
    return drop('signature_invalid', `its signature does not verify under key ${key.keyId} (${outcome})`);
  }
  if (outcome === 'ok' && distrusted) {
    return drop('key_distrusted', `key ${key.keyId} signed it at or after the instant distrustedKeys gives for that key, so it counts for nothing`);
  }
  const placed = placeSignedIat(key, claim.iat, 'The checkpoint');
  if (placed.placement === 'not-yet-active' || placed.placement === 'expired' || placed.placement === 'unplaceable') {
    return drop('outside_key_window', placed.detail);
  }
  if (refusedByHost(key) || outcome === 'unsupported-key-algorithm') return { state: 'refused', doc, key };
  return { state: 'kept', doc };
}

/** What a kept document shows against the chain, before acknowledgements. */
function compareOne(doc: ReadDocument, chain: AnchorChainView, byPosition: ReadonlyMap<number, unknown>):
  { kind: 'agree'; how: 'same_bytes' | 'same_tip'; detail: string } | { kind: 'disagree'; code: AnchorDisagreementCode; detail: string } {
  const P = doc.claim.position;
  const last = chain.lastEntryPosition;
  if (last === null || P > last) {
    return {
      kind: 'disagree',
      code: 'ANCHOR_CHAIN_CUT',
      detail: last === null
        ? `the anchor signs position ${P} of a chain of which nothing is held: ${entryRun(1, P, 'are')} missing`
        : `the anchor signs position ${P} and the last entry held is ${last}: ${entryRun(last + 1, P, 'are')} missing`,
    };
  }
  const held = byPosition.get(P);
  if (held === undefined) {
    return { kind: 'disagree', code: 'ANCHOR_CHAIN_CUT', detail: `the anchor signs position ${P} and no entry is held there` };
  }
  if (held !== doc.tip) {
    return {
      kind: 'disagree',
      code: 'ANCHOR_CHAIN_REWRITTEN',
      detail: `the anchor signs tip sha256:${doc.tip} at position ${P} and the entry held there has payloadHash ${JSON.stringify(held)}: the chain was written again at or below position ${P}`,
    };
  }
  const sha = sha256Hex(doc.bytes);
  const same = (chain.checkpoints ?? []).some((c) => c.chainPosition === P && c.coseSign1Sha256 === sha);
  return {
    kind: 'agree',
    how: same ? 'same_bytes' : 'same_tip',
    detail: same
      ? `the anchor holds the same checkpoint envelope the artifact carries at position ${P}`
      : `the anchor's signed tip at position ${P} is the payloadHash of the entry held there`,
  };
}

/**
 * The acknowledgement that accounts for a disagreement at `position` signed
 * at `anchorIat`, by the Server's rule: a signed finding `{ recordId:
 * chainKey, lo, hi }` with lo < P <= hi and lo at or below the last entry,
 * signed after the anchor (whole seconds, so an anchor in the same second is
 * not before it). A verified one first; else one this host could not compute.
 */
function coveringAcknowledgement(
  acknowledgements: readonly RewindAcknowledgement[],
  chain: AnchorChainView,
  position: number,
  anchorIat: number,
): { verified?: RewindAcknowledgement; uncomputable?: RewindAcknowledgement } {
  const lastHeld = chain.lastEntryPosition ?? 0;
  const covers = (a: RewindAcknowledgement): boolean => a.iat > anchorIat && a.coveredFindings.some((f) =>
    f.recordId.toLowerCase() === chain.chainKey.toLowerCase() && f.lo < position && position <= f.hi && f.lo <= lastHeld);
  const verified = acknowledgements.find((a) => a.state === 'verified' && covers(a));
  if (verified !== undefined) return { verified };
  const uncomputable = acknowledgements.find((a) => a.state === 'uncomputable' && covers(a));
  return uncomputable !== undefined ? { uncomputable } : {};
}

/**
 * Compare anchor documents with one chain.
 *
 * Every document gets one verdict: `agree`, `disagree` (with its code),
 * `accounted` (a disagreement an acknowledgement that verifies covers) or
 * `not_comparable` (with the reason). `findings` carries each unaccounted
 * disagreement, at most one per position and code, every ANCHOR_FORK before
 * any ANCHOR_CHAIN_CUT or ANCHOR_CHAIN_REWRITTEN (the failure order the
 * conformance corpus states: an acknowledgement that does not verify, which
 * the caller reports first, then a fork, then a cut or a rewrite), and a
 * CHAIN_UNSUPPORTED_ALGORITHM for each anchor this host refused to compute
 * and each disagreement only an acknowledgement this host refused would
 * account for. A refused anchor is never evidence either way: in a run that
 * assumes the host's refusals verified (`verifyAsIfHostComputed`) it is left
 * out rather than assumed, so a disagreement it would show never fails a
 * verdict, and an agreement never passes one.
 *
 * `keys` is the registry the artifact's entries are verified under, after the
 * trust walk. `acknowledgements` are the ones already judged
 * (`verifyRewindAcknowledgements` for an export, the platform-ops chain's
 * RESTORE_EPOCH entries for a dump).
 */
export function compareCheckpointAnchors(
  documents: readonly AnchorDocumentInput[],
  chain: AnchorChainView,
  keys: KeyRegistry,
  acknowledgements: readonly RewindAcknowledgement[] = [],
): AnchorComparison {
  const out: AnchorComparison = {
    applicability: documents.length === 0 ? 'skipped_no_input' : 'not_checked',
    chainKey: chain.chainKey,
    judgedThroughIat: chain.judgedThroughIat,
    verdicts: [],
    counts: { agree: 0, disagree: 0, accounted: 0, notComparable: 0 },
    findings: [],
    capped: [],
  };
  const subject = uuidSubjectDigest(chain.chainKey);
  const byPosition = new Map<number, unknown>(chain.entries.map((e) => [e.chainPosition, e.payloadHash]));
  const base = (input: AnchorDocumentInput, claim: SignedClaim | null, unsigned: string[]) => ({
    source: input.source,
    ...(input.objectKey !== undefined ? { objectKey: input.objectKey } : {}),
    position: claim?.position ?? null,
    iat: claim?.iat ?? null,
    keyId: claim?.kid ?? null,
    unsignedDisagreements: unsigned,
  });
  const verdictAt: Array<AnchorVerdict | null> = documents.map(() => null);
  const kept: Array<{ i: number; doc: ReadDocument; outcome: ReturnType<typeof compareOne> }> = [];

  documents.forEach((input, i) => {
    const read = readDocument(input);
    if (!read.ok) {
      verdictAt[i] = { ...base(input, read.claim, []), kind: 'not_comparable', reason: read.reason, detail: `${input.source}: ${read.detail}.` };
      return;
    }
    const { doc } = read;
    if (subject === null || doc.claim.subjectSha256 !== subject) {
      verdictAt[i] = { ...base(input, doc.claim, doc.unsignedDisagreements), kind: 'not_comparable', reason: 'other_chain', detail: `${input.source}: a checkpoint of chain ${doc.claim.sub}, not of ${chain.chainKey}.` };
      return;
    }
    const judged = judgeEnvelope(doc, keys);
    if (judged.state === 'dropped') {
      verdictAt[i] = { ...base(input, doc.claim, doc.unsignedDisagreements), kind: 'not_comparable', reason: judged.reason, detail: `${input.source}: ${judged.detail}; it is evidence of nothing.` };
      return;
    }
    const P = doc.claim.position;
    const part = chain.heldInPart;
    const outside = part !== undefined && ((part.firstHeld !== undefined && P < part.firstHeld) || (part.lastHeld !== undefined && P > part.lastHeld));
    const timed = chain.judgedThroughIat !== null && doc.claim.iat > chain.judgedThroughIat;
    const untimed = chain.judgedThroughIat === null && (chain.lastEntryPosition === null || P > chain.lastEntryPosition);
    const outcome = compareOne(doc, chain, byPosition);
    const unchecked = judged.state === 'refused' ? ` Its signature could NOT BE CHECKED on this host (key ${judged.key.keyId}) either.` : '';
    if (outside) {
      verdictAt[i] = {
        ...base(input, doc.claim, doc.unsignedDisagreements),
        kind: 'not_comparable',
        reason: 'chain_held_in_part',
        detail: `${input.source}: its checkpoint signs position ${P}, outside the run of the chain this artifact holds (${part.firstHeld ?? 1} to ${part.lastHeld ?? chain.lastEntryPosition ?? 'none'}): ${part.reason}${unchecked}`,
      };
      // A verified signed tip for its position still counts for the fork question.
      if (judged.state === 'kept') kept.push({ i, doc, outcome: { kind: 'agree', how: 'same_tip', detail: '' } });
      return;
    }
    if (judged.state === 'refused' && !timed && !untimed) {
      const wouldBe = outcome.kind === 'agree' ? 'agree' : outcome.code;
      verdictAt[i] = {
        ...base(input, doc.claim, doc.unsignedDisagreements),
        kind: 'not_comparable',
        reason: 'unsupported_algorithm',
        ifVerified: wouldBe,
        detail: `${input.source}: the signature of the checkpoint at position ${P} could NOT BE CHECKED on this host (key ${judged.key.keyId}), so it is evidence neither way; were it verified, ${outcome.detail}.`,
      };
      // Left out of a run that assumes the host's refusals verified: an
      // anchor this host cannot verify never fails a verdict, nor passes one.
      if (!isVerifyingAsIfHostComputed()) {
        out.findings.push({ position: P, code: 'CHAIN_UNSUPPORTED_ALGORITHM', detail: `Anchor ${input.source} at position ${P}: its checkpoint's signature could NOT BE CHECKED: key ${judged.key.keyId} commits to an algorithm this host cannot compute, or is reached only through a key statement this host could not check.` });
      }
      return;
    }
    const aboveEnd = chain.lastEntryPosition === null || P > chain.lastEntryPosition;
    if (timed) {
      const ownWord = aboveEnd && chain.readTimeGiven !== true;
      verdictAt[i] = {
        ...base(input, doc.claim, doc.unsignedDisagreements),
        kind: 'not_comparable',
        reason: 'signed_after_read',
        detail: ownWord
          ? `${input.source}: its checkpoint signs position ${P}, above the last entry held (${chain.lastEntryPosition ?? 'none'}), at iat ${doc.claim.iat}, after ${chain.judgedThroughIat}, the latest iat judged against the read time the artifact states about itself. That time is unsigned, so this anchor is either entries written after the read or a cut, and the verdict reads at best not anchored. Give the time the artifact was read as exportDate to judge it.${unchecked}`
          : `${input.source}: its checkpoint at position ${P} was signed at iat ${doc.claim.iat}, after ${chain.judgedThroughIat}, the latest iat judged against this read; it may cover entries written since.${unchecked}`,
      };
      if (ownWord) out.capped.push(`Anchor ${input.source} signs position ${P}, above the last entry held (${chain.lastEntryPosition ?? 'none'}), after the read time the artifact states about itself, which is unsigned. Give the time the artifact was read as exportDate to judge it.`);
      // A verified signed tip for its position still counts for the fork question.
      if (judged.state === 'kept') kept.push({ i, doc, outcome: { kind: 'agree', how: 'same_tip', detail: '' } });
      return;
    }
    if (untimed) {
      verdictAt[i] = {
        ...base(input, doc.claim, doc.unsignedDisagreements),
        kind: 'not_comparable',
        reason: 'no_read_time',
        detail: `${input.source}: its checkpoint signs position ${P}, above the last entry held (${chain.lastEntryPosition ?? 'none'}), and no read time is known, so entries written after the read cannot be told from a cut, and the verdict reads at best not anchored. Give the time the artifact was read as exportDate to judge it.${unchecked}`,
      };
      out.capped.push(`Anchor ${input.source} signs position ${P}, above the last entry held (${chain.lastEntryPosition ?? 'none'}), and no read time is known. Give the time the artifact was read as exportDate to judge it.`);
      if (judged.state === 'kept') kept.push({ i, doc, outcome: { kind: 'agree', how: 'same_tip', detail: '' } });
      return;
    }
    kept.push({ i, doc, outcome });
  });

  // A fork: two verified documents of one position over different signed
  // tips, whatever their read time, since a position is anchored once.
  const tipsAt = new Map<number, Set<string>>();
  for (const k of kept) {
    const set = tipsAt.get(k.doc.claim.position) ?? new Set<string>();
    set.add(k.doc.tip);
    tipsAt.set(k.doc.claim.position, set);
  }
  const reported = new Set<string>();
  for (const k of kept) {
    const P = k.doc.claim.position;
    const forked = (tipsAt.get(P)?.size ?? 0) > 1;
    const existing = verdictAt[k.i];
    if (existing !== null && !forked) continue;
    const b = base(k.doc.input, k.doc.claim, k.doc.unsignedDisagreements);
    let code: AnchorDisagreementCode;
    let detail: string;
    let anchorIat = k.doc.claim.iat;
    if (forked) {
      code = 'ANCHOR_FORK';
      const others = kept.filter((o) => o.doc.claim.position === P);
      anchorIat = Math.max(...others.map((o) => o.doc.claim.iat));
      detail = `${[...(tipsAt.get(P) ?? [])].length} anchors whose checkpoints verify sign different tips for position ${P} (${[...(tipsAt.get(P) ?? [])].map((t) => `sha256:${t}`).join(', ')})`;
    } else if (k.outcome.kind === 'agree') {
      verdictAt[k.i] = { ...b, kind: 'agree', how: k.outcome.how, detail: `${k.doc.input.source}: ${k.outcome.detail}.` };
      continue;
    } else {
      code = k.outcome.code;
      detail = k.outcome.detail;
    }
    const cover = coveringAcknowledgement(acknowledgements, chain, P, anchorIat);
    if (cover.verified !== undefined) {
      const a = cover.verified;
      verdictAt[k.i] = {
        ...b,
        kind: 'accounted',
        code,
        acknowledgement: { entryId: a.entryId, chainPosition: a.chainPosition, linkChecked: a.linkChecked },
        detail: `${k.doc.input.source}: ${detail}; an acknowledgement of lost history accounts for it (RESTORE_EPOCH ${a.entryId ?? 'with no id'} at platform-ops position ${a.chainPosition}, signed at iat ${a.iat}${a.linkChecked ? '' : '; its link in the platform-ops chain is established only by a dump of that chain'}).`,
      };
      continue;
    }
    const key = `${code}:${P}`;
    if (cover.uncomputable !== undefined) {
      const a = cover.uncomputable;
      verdictAt[k.i] = {
        ...b,
        kind: 'disagree',
        code,
        acknowledgementUncomputable: { entryId: a.entryId, chainPosition: a.chainPosition },
        detail: `${k.doc.input.source}: ${detail}; an acknowledgement this host could NOT CHECK (RESTORE_EPOCH ${a.entryId ?? 'with no id'} at platform-ops position ${a.chainPosition}) would account for it.`,
      };
      if (!reported.has(key)) {
        reported.add(key);
        out.findings.push({ position: P, code: 'CHAIN_UNSUPPORTED_ALGORITHM', detail: `Anchor at position ${P}: ${detail}, and the acknowledgement that would account for it could NOT BE CHECKED on this host.` });
      }
      continue;
    }
    verdictAt[k.i] = { ...b, kind: 'disagree', code, detail: `${k.doc.input.source}: ${detail}.` };
    if (!reported.has(key)) {
      reported.add(key);
      out.findings.push({ position: P, code, detail: `Anchor ${k.doc.input.source}: ${detail}, and no acknowledgement of lost history that verifies accounts for it.` });
    }
  }

  for (const v of verdictAt) {
    if (v === null) continue;
    out.verdicts.push(v);
    if (v.kind === 'agree') out.counts.agree++;
    else if (v.kind === 'disagree') out.counts.disagree++;
    else if (v.kind === 'accounted') out.counts.accounted++;
    else out.counts.notComparable++;
  }
  if (out.counts.agree + out.counts.disagree + out.counts.accounted > 0
    || out.verdicts.some((v) => v.kind === 'not_comparable' && v.reason === 'unsupported_algorithm')) {
    out.applicability = 'applied';
  }
  // A fork is the first failure wherever it sits: whichever tip the chain
  // holds, one of two signed documents disagrees with it, so a cut or a
  // rewrite read from either document alone follows from the fork. The sort
  // is stable, so each class keeps the order the documents were given in.
  const rank = (f: AnchorFinding): number => (f.code === 'ANCHOR_FORK' ? 0 : 1);
  out.findings.sort((a, b) => rank(a) - rank(b));
  return out;
}

/**
 * The acknowledgement a RESTORE_EPOCH envelope signs, read from the signed
 * bytes alone: null when it is not a platform-ops RESTORE_EPOCH whose signed
 * payload carries `coveredFindings` (a restore marker carries none). Its
 * signature and link are the caller's to have checked; `state` and
 * `linkChecked` say what the caller established.
 */
export function rewindAcknowledgementOf(
  coseSign1: Uint8Array,
  entryId: string | null,
  state: RewindAcknowledgement['state'],
  linkChecked: boolean,
): RewindAcknowledgement | null {
  const claim = decodeSignedClaim(coseSign1);
  if (claim === null) return null;
  const read = signedCoveredFindings(claim);
  if (read === null) return null;
  return { entryId, chainPosition: claim.position, state, iat: claim.iat, coveredFindings: read, linkChecked };
}

/** The signed `coveredFindings` of a platform-ops RESTORE_EPOCH claim, or null when the claim is not one. */
function signedCoveredFindings(claim: SignedClaim): CoveredFinding[] | null {
  const p = claim.predicate;
  if (p['entry_type'] !== 'RESTORE_EPOCH' || p['record_id'] !== PLATFORM_OPS_CHAIN_KEY) return null;
  // A chain entry's subject digests the uuid's text, where a checkpoint's digests its 16 bytes.
  if (claim.subjectSha256 !== sha256HexString(PLATFORM_OPS_CHAIN_KEY)) return null;
  const payload = p['payload'];
  if (!isRecord(payload) || !Array.isArray(payload['coveredFindings'])) return null;
  const out: CoveredFinding[] = [];
  for (const f of payload['coveredFindings'] as unknown[]) {
    if (!isRecord(f)) continue;
    const { recordId, lo, hi, finding } = f;
    if (typeof recordId === 'string' && typeof lo === 'number' && typeof hi === 'number') {
      out.push({ recordId, lo, hi, finding: typeof finding === 'string' ? finding : String(finding) });
    }
  }
  return out;
}

/** One `checkpointEvidence.acknowledgedRewinds` item (Server 4.0.0 and later). */
export interface AcknowledgedRewindInput {
  entryId: string;
  /** Its position on the platform-ops chain. */
  chainPosition: number;
  createdAt: string;
  signingKeyId: string | null;
  /** Base64 COSE_Sign1 of the RESTORE_EPOCH entry. */
  coseSign1: string;
  /** The row's unsigned copy of the signed findings naming this chain. */
  coveredRanges: Array<{ lo: number; hi: number; finding: string }>;
}

/** What one listed acknowledgement showed. */
export interface AcknowledgementVerdict {
  entryId: string | null;
  chainPosition: number | null;
  /**
   * `verified`: signed under an anchored key inside its window at its signed
   * iat, and its row and unsigned copy agree with the envelope. `accounted`:
   * signed by a key a distrusted-key entry sets aside, so it covers nothing.
   * `unsigned`: written before the install began signing; it covers nothing.
   * `uncomputable`: this host refused to compute its signature. `failed`:
   * see the finding.
   */
  state: 'verified' | 'accounted' | 'unsigned' | 'uncomputable' | 'failed';
  /** The signed findings naming this chain, when the envelope could be read. */
  coveredFindings: CoveredFinding[];
  detail: string;
}

/** What the export's acknowledgements showed. */
export interface AcknowledgementReport {
  applicability: CheckApplicability;
  present: number;
  verified: number;
  items: AcknowledgementVerdict[];
  /**
   * Always false on an export: each envelope is verified on its own, and its
   * link in the platform-ops chain (its previousHash the payloadHash before
   * it) is established only by a dump of that chain.
   */
  linkChecked: false;
}

/**
 * Hold a bulk export page's `acknowledgedRewinds` item to its envelope, as a
 * record export's is: the Server writes its unsigned `coveredRanges` as the
 * signed `coveredFindings` that name a chain the page holds rows of, each
 * with its `recordId`, in signed order. The reason they differ, or null when
 * they agree or the envelope does not decode (which the acknowledgement's
 * own verification reports).
 */
export function pageAcknowledgementCopyDisagreement(item: unknown, pageChainKeys: ReadonlySet<string>): string | null {
  if (!isRecord(item) || typeof item['coseSign1'] !== 'string') return null;
  const claim = decodeSignedClaim(Buffer.from(item['coseSign1'], 'base64'));
  const signed = claim === null ? null : signedCoveredFindings(claim);
  if (signed === null) return null;
  const mine = signed.filter((f) => pageChainKeys.has(f.recordId.toLowerCase())).map((f) => ({ recordId: f.recordId, lo: f.lo, hi: f.hi, finding: f.finding }));
  const ranges = item['coveredRanges'];
  if (!Array.isArray(ranges)) return `it carries no coveredRanges, and its signed coveredFindings for the chains the page holds are ${JSON.stringify(mine)}`;
  const copy = ranges.map((r: unknown) => (isRecord(r) ? { recordId: r['recordId'], lo: r['lo'], hi: r['hi'], finding: r['finding'] } : r));
  return JSON.stringify(copy) === JSON.stringify(mine) ? null : `the unsigned coveredRanges ${JSON.stringify(copy)} are not the signed coveredFindings for the chains the page holds ${JSON.stringify(mine)}`;
}

/**
 * Verify the acknowledgements of lost history an export lists for its chain:
 * each envelope decodes as a platform-ops RESTORE_EPOCH at the position its
 * row names, under the kid its row names, verifies under an anchored key
 * inside that key's window at its signed `iat`, and its row's unsigned
 * `coveredRanges` are its signed `coveredFindings` for this chain. A failure
 * is REWIND_ACKNOWLEDGEMENT_INVALID (CHAIN_SIGNATURE_MISSING_KEY for a kid no
 * key answers to), and the acknowledgement then covers nothing. One this host
 * refused to compute is CHAIN_UNSUPPORTED_ALGORITHM and covers nothing here.
 */
export function verifyRewindAcknowledgements(
  items: unknown,
  chainKey: string,
  keys: KeyRegistry,
  signingSince: string | null,
  supplied = false,
): { report: AcknowledgementReport; acknowledgements: RewindAcknowledgement[]; findings: AnchorFinding[] } {
  const list = Array.isArray(items) ? items : [];
  const report: AcknowledgementReport = { applicability: list.length === 0 ? 'skipped_no_input' : 'applied', present: list.length, verified: 0, items: [], linkChecked: false };
  const acknowledgements: RewindAcknowledgement[] = [];
  const findings: AnchorFinding[] = [];
  if (items !== undefined && items !== null && !Array.isArray(items)) {
    report.applicability = 'applied';
    findings.push({ position: 0, code: 'REWIND_ACKNOWLEDGEMENT_INVALID', detail: supplied ? 'The acknowledgements given are not an array.' : 'checkpointEvidence.acknowledgedRewinds is not an array.' });
    return { report, acknowledgements, findings };
  }
  list.forEach((raw, index) => {
    const item: Partial<AcknowledgedRewindInput> = isRecord(raw) ? raw : {};
    const entryId = typeof item.entryId === 'string' ? item.entryId : null;
    const position = Number.isSafeInteger(item.chainPosition) ? item.chainPosition as number : null;
    const label = `${supplied ? 'Given acknowledgement' : 'Acknowledgement'} ${index + 1} (RESTORE_EPOCH ${entryId ?? 'with no entryId'})`;
    const verdict = (state: AcknowledgementVerdict['state'], detail: string, covered: CoveredFinding[] = []): void => {
      report.items.push({ entryId, chainPosition: position, state, coveredFindings: covered, detail });
    };
    const fail = (detail: string, code: FailureCode = 'REWIND_ACKNOWLEDGEMENT_INVALID', covered: CoveredFinding[] = []): void => {
      verdict(code === 'CHAIN_UNSUPPORTED_ALGORITHM' ? 'uncomputable' : 'failed', `${label}: ${detail}`, covered);
      findings.push({ position: 0, code, detail: `${label}: ${detail}` });
    };
    if (entryId === null || position === null || typeof item.coseSign1 !== 'string' || (!supplied && !Array.isArray(item.coveredRanges))
      || !(item.signingKeyId === null || typeof item.signingKeyId === 'string')) {
      fail(`the item is not { entryId, chainPosition, createdAt, signingKeyId, coseSign1${supplied ? '' : ', coveredRanges'} }.`);
      return;
    }
    const bytes = Buffer.from(item.coseSign1, 'base64');
    const claim = decodeSignedClaim(bytes);
    const signed = claim === null ? null : signedCoveredFindings(claim);
    if (claim === null || signed === null) {
      fail('its coseSign1 does not decode as a signed platform-ops RESTORE_EPOCH carrying coveredFindings.');
      return;
    }
    const mine = supplied ? signed : signed.filter((f) => f.recordId === chainKey);
    if (claim.position !== position || claim.kid !== (item.signingKeyId ?? UNSIGNED_KID)) {
      fail(`its row says platform-ops position ${position} and key ${JSON.stringify(item.signingKeyId)}, and its envelope signs position ${claim.position} and kid ${claim.kid}.`, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      return;
    }
    // A given acknowledgement's unsigned copy, when it carries one, is the
    // view of the chain it was exported with, not of this one: only the
    // signed coveredFindings are read.
    const copy = supplied ? null : (item.coveredRanges ?? []).map((r) => (isRecord(r) ? { lo: r['lo'], hi: r['hi'], finding: r['finding'] } : r));
    const signedCopy = mine.map((f) => ({ lo: f.lo, hi: f.hi, finding: f.finding }));
    if (copy !== null && JSON.stringify(copy) !== JSON.stringify(signedCopy)) {
      fail(`the unsigned coveredRanges ${JSON.stringify(copy)} are not the signed coveredFindings for this chain ${JSON.stringify(signedCopy)}.`, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      return;
    }
    if (item.signingKeyId === null) {
      if (writtenWhileSigning(item.createdAt, signingSince)) {
        fail(`it is unsigned and was written ${String(item.createdAt)}, at or after the install began signing (${String(signingSince)}).`, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      } else {
        verdict('unsigned', `${label}: unsigned, written before the install began signing; it covers nothing here.`, mine);
      }
      return;
    }
    const key = keys.get(item.signingKeyId);
    if (key === undefined) {
      fail(`its signingKeyId ${item.signingKeyId} is not among the keys this verification holds.`, 'CHAIN_SIGNATURE_MISSING_KEY', mine);
      return;
    }
    const distrusted = distrustAccounts(key, iatInstant(claim.iat));
    if (key.trust === 'unanchored' && !distrusted) {
      fail(`key ${key.keyId} is not linked by signed key statements to a trust anchor.`, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      return;
    }
    const outcome = verifyCoseSign1(bytes, key.spkiBase64);
    if (outcome !== 'ok' && outcome !== 'unsupported-key-algorithm') {
      fail(`its signature does not verify under key ${key.keyId} (${outcome}).`, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      return;
    }
    if (outcome === 'ok' && distrusted) {
      verdict('accounted', `${label}: signed by key ${key.keyId} at or after the instant distrustedKeys gives for it; it covers nothing.`, mine);
      return;
    }
    const placed = placeSignedIat(key, claim.iat, 'The acknowledgement');
    if (placed.placement === 'not-yet-active' || placed.placement === 'expired' || placed.placement === 'unplaceable') {
      fail(placed.detail, 'REWIND_ACKNOWLEDGEMENT_INVALID', mine);
      return;
    }
    // A run that assumes this host's refusals verified takes the signature as
    // verified; a key type this build cannot compute stays refused.
    const assumed = isVerifyingAsIfHostComputed() && outcome === 'ok';
    if (!assumed && (outcome === 'unsupported-key-algorithm' || refusedByHost(key))) {
      fail(`its signature could NOT BE CHECKED: key ${key.keyId} commits to an algorithm this host cannot compute, or is reached only through a key statement this host could not check. It covers nothing here.`, 'CHAIN_UNSUPPORTED_ALGORITHM', mine);
      acknowledgements.push({ entryId, chainPosition: position, state: 'uncomputable', iat: claim.iat, coveredFindings: signed, linkChecked: false });
      return;
    }
    report.verified++;
    verdict('verified', `${label}: verified under key ${key.keyId}; its link in the platform-ops chain is established only by a dump of that chain.`, mine);
    acknowledgements.push({ entryId, chainPosition: position, state: 'verified', iat: claim.iat, coveredFindings: signed, linkChecked: false });
  });
  return { report, acknowledgements, findings };
}

/**
 * The relative path of a file in a copy of the anchor bucket, as the key it
 * was stored under: a path ending `vault-anchors/<instanceId>/<chainKey>/<P>.json`
 * keeps that tail, and one that is exactly `<instanceId>/<chainKey>/<P>.json`
 * (a copy of the `vault-anchors/` prefix) gains the prefix. Undefined for any
 * other path, which names no key.
 */
export function anchorObjectKeyOfPath(relativePath: string): string | undefined {
  const parts = relativePath.split(/[\\/]+/).filter((p) => p !== '' && p !== '.');
  const at = parts.lastIndexOf('vault-anchors');
  const tail = at !== -1 && parts.length - at === 4 ? parts.slice(at + 1) : parts.length === 3 ? parts : null;
  if (tail === null || !UUID.test(tail[1] ?? '') || !/^\d+\.json$/.test(tail[2] ?? '')) return undefined;
  return `vault-anchors/${tail.join('/')}`;
}

