/**
 * The signed evidence an export carries beside its chain: the record's latest
 * checkpoint (`exportMetadata.checkpointEvidence.checkpoint`) and, on a
 * `?receipts=true` export, one SCITT Receipt per entry (`integrity.receipt`).
 *
 * A checkpoint is what holds a chain's length: a chain cut from the end still
 * links and verifies entry by entry, and the counts the export states are
 * unsigned. The embedded checkpoint is held to the same checks, in the same
 * order and under the same codes, as a dump's `vault_checkpoints` row, with
 * its key resolved through the same registry (and trust walk) as the entries.
 */
import type { CheckApplicability, KeyRegistry, VerificationKey } from './chain.js';
import { distrustAccounts, writtenWhileSigning } from './chain.js';
import { placeSignedIat, VAULT_CHECKPOINT_PREDICATE_TYPE } from './anchors.js';
import { decodeSignedClaim, UNSIGNED_KID, uuidSubjectDigest } from './claim.js';
import type { FailureCode } from './failures.js';
import { decodeCoseSign1, extractKid, extractReceiptInclusionProof, sha256Hex, verifyCoseSign1, verifyReceipt } from './primitives.js';

/** The checkpoint a `checkpointEvidence` block embeds (only the fields the verifier reads). */
export interface ExportCheckpointInput {
  id?: string;
  chainPosition: number;
  /** `sha256:<hex>`, the row's copy of the signed `predicate.chain_tip_hash`. */
  chainTipHash: string;
  signingKeyId: string | null;
  createdAt: string;
  /** Base64 COSE_Sign1 over the vault-checkpoint in-toto Statement. */
  coseSign1: string;
  /** Lowercase hex sha256 of the `coseSign1` bytes. */
  coseSign1Sha256?: string;
  /** The Server's own answer; never read as one. */
  envelopeVerified?: boolean;
}

/** `exportMetadata.checkpointEvidence` (Server 3.0.0 and later), the fields the verifier reads. */
export interface CheckpointEvidenceInput {
  version?: number;
  chainKey?: string;
  coverage?: 'tip_covered' | 'tip_uncovered' | 'no_checkpoint' | 'chain_short_of_checkpoint' | (string & {});
  lastEntryPosition?: number | null;
  coveredThroughPosition?: number | null;
  checkpoint?: ExportCheckpointInput | null;
  [key: string]: unknown;
}

export interface CheckpointFinding {
  position: number;
  code: FailureCode;
  detail: string;
}

/** What the embedded checkpoint showed. */
export interface CheckpointEvidenceReport {
  /** The position the checkpoint signs, or null when the export embeds none. */
  position: number | null;
  /** `verified`: signed, its key resolved and its signature verified. `unsigned`: written before signing began. `accounted`: signed by a key `distrustedKeys` sets aside. */
  state: 'verified' | 'unsigned' | 'accounted' | 'failed' | 'absent';
}

interface EntryView {
  chainPosition: number;
  payloadHash: unknown;
}

/**
 * Hold the chain to the checkpoint the export embeds. Mirrors the dump's
 * checkpoint walk: the entry at its position, its hash, its signed claim
 * against its row (predicate type, position, count, range, tip, subject,
 * kid), then unsigned-after-signing, key resolution, signature and the key
 * window at the signed iat.
 */
export function verifyExportCheckpoint(
  recordId: string,
  evidence: unknown,
  entries: readonly EntryView[],
  keys: KeyRegistry,
  signingSince: string | null,
): { applicability: CheckApplicability; report: CheckpointEvidenceReport; finding?: CheckpointFinding } {
  if (evidence === undefined || evidence === null) {
    return { applicability: 'skipped_no_input', report: { position: null, state: 'absent' } };
  }
  const ev = evidence as CheckpointEvidenceInput;
  const fail = (position: number, code: FailureCode, detail: string) => ({
    applicability: 'applied' as const,
    report: { position, state: 'failed' as const },
    finding: { position, code, detail },
  });
  if (typeof evidence !== 'object' || Array.isArray(evidence)) {
    return fail(0, 'CHECKPOINT_CLAIM_MISMATCH', 'exportMetadata.checkpointEvidence is not an object.');
  }
  const cp = ev.checkpoint;
  if (cp === undefined || cp === null) {
    // `no_checkpoint` is the only coverage with no checkpoint behind it.
    if (ev.coverage !== undefined && ev.coverage !== 'no_checkpoint') {
      return fail(0, 'CHECKPOINT_ROW_MISSING', `checkpointEvidence states coverage ${JSON.stringify(ev.coverage)} but embeds no checkpoint.`);
    }
    return { applicability: 'skipped_no_input', report: { position: null, state: 'absent' } };
  }
  if (typeof cp !== 'object' || !Number.isSafeInteger(cp.chainPosition) || cp.chainPosition < 1) {
    return fail(0, 'CHECKPOINT_CLAIM_MISMATCH', 'checkpointEvidence.checkpoint carries no positive integer chainPosition.');
  }
  const at = cp.chainPosition;
  const label = `Checkpoint at position ${at}`;
  if (ev.chainKey !== undefined && ev.chainKey !== recordId) {
    return fail(at, 'CHECKPOINT_CLAIM_MISMATCH', `${label}: checkpointEvidence.chainKey ${JSON.stringify(ev.chainKey)} is not this export's record ${recordId}.`);
  }
  const entry = entries.find((e) => e.chainPosition === at);
  if (!entry) {
    return fail(at, 'CHECKPOINT_ROW_MISSING', `${label}: the export holds no entry at that position (it holds ${entries.length}), so entries the checkpoint signs were cut.`);
  }
  const tip = typeof cp.chainTipHash === 'string' && cp.chainTipHash.startsWith('sha256:') ? cp.chainTipHash.slice('sha256:'.length) : null;
  if (tip === null || entry.payloadHash !== tip) {
    return fail(at, 'CHECKPOINT_HASH_MISMATCH', `${label}: chainTipHash ${JSON.stringify(cp.chainTipHash ?? null)} is not the payloadHash of the entry there.`);
  }
  const bytes = typeof cp.coseSign1 === 'string' ? Buffer.from(cp.coseSign1, 'base64') : Buffer.alloc(0);
  if (cp.coseSign1Sha256 !== undefined && cp.coseSign1Sha256 !== sha256Hex(bytes)) {
    return fail(at, 'CHECKPOINT_CLAIM_MISMATCH', `${label}: coseSign1Sha256 is not the sha256 of coseSign1.`);
  }
  // Set aside before the claim is read, as the dump does: a row signed by a
  // distrusted key the walk accounts for is never evidence.
  if (cp.signingKeyId !== null && cp.signingKeyId !== undefined) {
    const key = keys.get(cp.signingKeyId);
    if (key && distrustAccounts(key, cp.createdAt) && verifyCoseSign1(bytes, key.spkiBase64) === 'ok') {
      return { applicability: 'applied', report: { position: at, state: 'accounted' } };
    }
  }
  const claim = decodeSignedClaim(bytes);
  const disagreement = claim === null
    ? 'cose_sign1 does not decode as a signed AGLedger claim'
    : firstDisagreement([
        ['predicateType', claim.predicateType, VAULT_CHECKPOINT_PREDICATE_TYPE],
        ['position', claim.position, at],
        ['count', claim.predicate['count'], at],
        ['range.start', (claim.predicate['range'] as Record<string, unknown> | undefined)?.['start'], 1],
        ['range.end', (claim.predicate['range'] as Record<string, unknown> | undefined)?.['end'], at],
        ['chain_tip_hash', claim.predicate['chain_tip_hash'], `sha256:${tip}`],
        ['subject digest', claim.subjectSha256, uuidSubjectDigest(recordId)],
        ['kid', claim.kid, cp.signingKeyId ?? UNSIGNED_KID],
      ]);
  if (disagreement !== null) {
    return fail(at, 'CHECKPOINT_CLAIM_MISMATCH', `${label}: checkpoint claim does not match its row: ${disagreement}`);
  }
  if (cp.signingKeyId === null || cp.signingKeyId === undefined) {
    if (writtenWhileSigning(cp.createdAt, signingSince)) {
      return fail(at, 'CHECKPOINT_UNSIGNED', `${label}: checkpoint has no signingKeyId but was written ${String(cp.createdAt)}, at or after the earliest signing key activation ${String(signingSince)}`);
    }
    return { applicability: 'applied', report: { position: at, state: 'unsigned' } };
  }
  const key = keys.get(cp.signingKeyId);
  if (!key) {
    return fail(at, 'CHAIN_SIGNATURE_MISSING_KEY', `${label}: checkpoint signingKeyId "${cp.signingKeyId}" is not among the keys this verification holds.`);
  }
  const keyed = keyVerdict(key, label);
  if (keyed !== null) return fail(at, keyed.code, keyed.detail);
  const outcome = verifyCoseSign1(bytes, key.spkiBase64);
  if (outcome !== 'ok') {
    return outcome === 'unsupported-key-algorithm'
      ? fail(at, 'CHAIN_UNSUPPORTED_ALGORITHM', `${label}: this checkpoint's signature could NOT BE CHECKED: key ${key.keyId} commits to an algorithm this host cannot compute.`)
      : fail(at, 'CHECKPOINT_SIGNATURE_INVALID', `${label}: checkpoint COSE_Sign1 signature does not verify (${outcome})`);
  }
  // Placed by the iat it signs, with the Server's clock-skew allowance at
  // each edge: the row's createdAt is unsigned.
  const placed = placeSignedIat(key, (claim as NonNullable<typeof claim>).iat, 'Checkpoint');
  switch (placed.placement) {
    case 'inside':
    case 'accounted':
      return { applicability: 'applied', report: { position: at, state: 'verified' } };
    case 'not-yet-active':
      return fail(at, 'CHECKPOINT_KEY_NOT_YET_ACTIVE', `${label}: ${placed.detail}`);
    case 'expired':
      return fail(at, 'CHECKPOINT_KEY_EXPIRED', `${label}: ${placed.detail}`);
    case 'unplaceable':
      return fail(at, 'CHAIN_MALFORMED_ENTRY', `${label}: ${placed.detail}`);
  }
}

/** The walk's verdict on a key a checkpoint or Receipt names, in the dump's order. */
function keyVerdict(key: VerificationKey, label: string): { code: FailureCode; detail: string } | null {
  if (key.trust === 'unanchored') {
    return { code: 'CHECKPOINT_KEY_UNANCHORED', detail: `${label}: key ${key.keyId} is published with the export, but no signed key statement links it to a trust anchor.` };
  }
  if (key.trust === 'undecided') {
    return { code: 'CHAIN_UNSUPPORTED_ALGORITHM', detail: `${label}: the signature could NOT BE CHECKED. Key ${key.keyId} is reached only through a key statement signed under an algorithm this host cannot compute.` };
  }
  return null;
}

function firstDisagreement(fields: Array<[string, unknown, unknown]>): string | null {
  for (const [field, signed, row] of fields) {
    if (signed !== row) return `the signed ${field} ${JSON.stringify(signed ?? null)} is not the row's ${JSON.stringify(row ?? null)}`;
  }
  return null;
}

/** Receipts present on the export vs verified. */
export interface ReceiptCounts {
  present: number;
  verified: number;
}

interface ReceiptEntryView {
  chainPosition: number;
  coseSign1: unknown;
  receipt: unknown;
}

/**
 * Verify every Receipt a `?receipts=true` export carries: the Transparency
 * Service signature under the key its protected-header kid names, resolved
 * through the same registry as the entries, and the RFC 9162 inclusion of the
 * entry's own COSE_Sign1 bytes at leaf `chainPosition - 1` of a tree no
 * larger than the chain. A Receipt on some entries and not others is a
 * finding: the Server issues one per entry or none.
 */
export function verifyExportReceipts(
  entries: readonly ReceiptEntryView[],
  keys: KeyRegistry,
): { applicability: CheckApplicability; counts: ReceiptCounts; finding?: CheckpointFinding } {
  const carrying = entries.filter((e) => e.receipt !== undefined && e.receipt !== null);
  const counts: ReceiptCounts = { present: carrying.length, verified: 0 };
  if (carrying.length === 0) return { applicability: 'skipped_no_input', counts };
  const fail = (position: number, detail: string, code: FailureCode = 'RECEIPT_INVALID') => ({
    applicability: 'applied' as const,
    counts,
    finding: { position, code, detail },
  });
  for (const e of entries) {
    const at = e.chainPosition;
    if (e.receipt === undefined || e.receipt === null) {
      return fail(at, `Entry ${at} carries no receipt while ${carrying.length} other entries of this export do; the Server issues one for every entry or for none.`);
    }
    if (typeof e.receipt !== 'string' || typeof e.coseSign1 !== 'string') {
      return fail(at, `Entry ${at}: receipt is not base64 text.`);
    }
    const receipt = Buffer.from(e.receipt, 'base64');
    const claim = decodeReceiptKid(receipt);
    if (claim === null) return fail(at, `Entry ${at}: receipt does not decode as a COSE_Sign1 with a kid.`);
    const key = keys.get(claim);
    if (!key) {
      return fail(at, `Entry ${at}: receipt kid "${claim}" is not among the keys this verification holds.`, 'CHAIN_SIGNATURE_MISSING_KEY');
    }
    const keyed = keyVerdict(key, `Entry ${at} receipt`);
    if (keyed !== null) return fail(at, keyed.detail, keyed.code === 'CHECKPOINT_KEY_UNANCHORED' ? 'RECEIPT_INVALID' : keyed.code);
    const proof = receiptLeaf(receipt);
    if (proof === null || proof.leafIndex !== at - 1 || proof.treeSize > entries.length || proof.treeSize < at) {
      return fail(at, `Entry ${at}: receipt names leaf ${proof?.leafIndex ?? 'none'} of a ${proof?.treeSize ?? '?'}-leaf tree, not leaf ${at - 1} of this ${entries.length}-entry chain.`);
    }
    const outcome = verifyReceipt(receipt, Buffer.from(e.coseSign1, 'base64'), key.spkiBase64);
    if (outcome === 'unsupported-algorithm') {
      return fail(at, `Entry ${at}: this receipt's signature could NOT BE CHECKED: key ${key.keyId} commits to an algorithm this host cannot compute.`, 'CHAIN_UNSUPPORTED_ALGORITHM');
    }
    if (outcome !== 'ok') return fail(at, `Entry ${at}: receipt does not verify (${outcome}).`);
    counts.verified += 1;
  }
  return { applicability: 'applied', counts };
}

function decodeReceiptKid(bytes: Uint8Array): string | null {
  const parts = decodeCoseSign1(bytes);
  return parts ? extractKid(parts.protectedBstr) : null;
}

function receiptLeaf(bytes: Uint8Array): { leafIndex: number; treeSize: number } | null {
  const proof = extractReceiptInclusionProof(bytes);
  return proof === null ? null : { leafIndex: proof.leafIndex, treeSize: proof.treeSize };
}
