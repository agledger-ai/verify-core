/**
 * The cross-party read log as the Server serves it over its API, verified
 * offline: the signed tree heads of `GET /v1/audit/org-reads/checkpoints` and
 * `GET /v1/audit/org-reads/checkpoints/{id}` (the cosign response included),
 * the inclusion proofs of `GET /v1/audit/org-reads/checkpoints/{id}/proof`,
 * and the leaves of `GET /v1/audit/org-reads`.
 *
 * Each tree head is a COSE_Sign1 envelope over a vault-checkpoint in-toto
 * Statement: the RFC 9162 Merkle root over leaves [0, treeSize) as subject and
 * as `chain_tip_hash`, the tree size as chain position and `count`, the range
 * 0 to treeSize - 1, the org as CWT `sub`, the time as CWT `iat`, and the
 * signing key as the protected-header kid. Every one of those is held to the
 * field the document serves beside it, under the codes a dump's read log is
 * held to (TENANT_CHECKPOINT_*), and the signature is verified under a key
 * resolved and walked from the caller's anchors as `verifyAuditExport`
 * resolves an export's keys.
 *
 * A leaf as the API lists it carries its leaf hash and the columns of its
 * row, not the envelope that hash is taken over, so its columns are bound to
 * nothing signed: what a listing establishes is the leaf hashes. A leaf as a
 * dump's `org_admin_reads` row carries the envelope (`cose_sign1`), and is
 * held to it as the dump verifier holds it (TENANT_READ_*).
 */
import { suppliedKeyContext, type SuppliedKeyContext, type VerifyExportOptions } from './audit-export.js';
import type { VerificationKey } from './chain.js';
import { placeInKeyWindow, writtenWhileSigning } from './chain.js';
import { KEY_WINDOW_CLOCK_SKEW_SECONDS, VAULT_CHECKPOINT_PREDICATE_TYPE } from './anchors.js';
import { decodeSignedClaim, UNSIGNED_KID, uuidSubjectDigest, type SignedClaim } from './claim.js';
import type { FailureCode } from './failures.js';
import { rfc3339Ms } from './instant.js';
import { assertKnownOptions } from './options.js';
import {
  decodeCoseSign1,
  extractActorClaim,
  hasComputableAnchor,
  isVerifyingAsIfHostComputed,
  orgReadLeafHash,
  orgReadMerkleRoot,
  resolveKeyAlgorithmOrHostRefused,
  runtimeBelowFloor,
  runtimeCanCompute,
  uncomputableAlgorithms,
  verifyAsIfHostComputed,
  verifyCoseSign1,
  verifyOrgReadInclusion,
  verifySignatureBytes,
  anchorAlgorithms,
  type RuntimeBelowFloor,
  type Uncomputable,
} from './primitives.js';
import {
  pinReachesNoKey,
  settleKeyTrust,
  unverifiableVerdict,
  verdictOf,
  type KeyTrustReport,
  type Verdict,
} from './key-statements.js';

// --- The documents, as the Server serves them ---

/**
 * One signed tree head: `GET /v1/audit/org-reads/checkpoints/{id}`, one row of
 * the checkpoint listing's `data`, or the `POST .../cosign` response (whose
 * `nextSteps` is not read).
 *
 * The Server sends every field. Those marked optional are optional here so a
 * client's own type for the response is taken as it is: a tree head without
 * `coseSign1Base64` is not a tree head (`TypeError`), and one without `logId`
 * or `signingKeyId` fails `TENANT_CHECKPOINT_CLAIM_MISMATCH`, since its
 * envelope signs both.
 */
export interface OrgReadCheckpointInput {
  id: string;
  orgId: string;
  treeSize: number;
  /** Lowercase hex RFC 9162 root over leaves [0, treeSize). */
  rootHash: string;
  /** RFC 3339; the envelope signs it, in whole seconds, as CWT `iat`. */
  checkpointAt: string;
  /** The log the tree head is about; the Server writes the org id, and signs it as CWT `sub`. */
  logId?: string;
  /** Base64 of the COSE_Sign1 envelope: the signed tree head. */
  coseSign1Base64?: string;
  /** The vault key that signed it, or null on a tree head written before the install signed. */
  signingKeyId?: string | null;
  /** A witness's signature over the tree head, stored as the witness gave it; null until cosigned. */
  witnessSignature?: string | null;
  witnessKeyId?: string | null;
  witnessCosignedAt?: string | null;
  nextSteps?: unknown;
}

/** One page of `GET /v1/audit/org-reads/checkpoints`. */
export interface OrgReadCheckpointsPage {
  /** The sweep's cadence and the leaves it has not covered yet. Unsigned; not read. */
  checkpointing?: object;
  data: OrgReadCheckpointInput[];
  total?: number;
  nextCursor?: string | null;
  hasMore?: boolean;
}

/** `GET /v1/audit/org-reads/checkpoints/{id}/proof?leaf=<leafIndex>`. */
export interface OrgReadProofInput {
  leafIndex: number;
  leafHash: string;
  /** The Server sends it; a proof without it fails `TENANT_READ_PROOF_INVALID`. */
  treeSize?: number;
  rootHash: string;
  /** The RFC 9162 section 2.1.3.1 audit path, leaf level first, each lowercase hex. */
  path: string[];
}

/** One leaf of `GET /v1/audit/org-reads` (`data[]`). */
export interface OrgReadEntryInput {
  id: string;
  orgId: string;
  leafIndex: number;
  /** hex(sha256(0x00 || cose_sign1)) of the leaf's envelope, which the listing does not carry. */
  leafHash: string;
  recordId: string;
  callerKeyId: string | null;
  callerOidc?: { iss: string; sub: string } | null;
  /** The agent the reading key belongs to, when the reader was an agent (a permit's approver). */
  callerAgentId?: string | null;
  filterApplied: string;
  readContext: string;
  exportBatchId: string | null;
  readAt: string;
}

/** One page of `GET /v1/audit/org-reads`. */
export interface OrgReadEntriesPage {
  data: OrgReadEntryInput[];
  total?: number;
  nextCursor?: string | null;
  hasMore?: boolean;
}

/** One row of a dump's `org_admin_reads.ndjson`: a leaf with the envelope its hash is taken over. */
export interface OrgReadDumpRow {
  id: string;
  org_id: string;
  caller_key_id: string;
  record_id: string;
  filter_applied: string;
  read_context: string;
  export_batch_id: string | null;
  read_at: string;
  leaf_index: number;
  leaf_hash: string;
  /** Base64 of the leaf's COSE_Sign1 envelope (an org-read claim). */
  cose_sign1: string;
  actor_oidc_iss?: string | null;
  actor_oidc_sub?: string | null;
}

/**
 * A witness key: SPKI DER, base64, of an Ed25519, ES256, ES384 or ML-DSA key.
 * `keyId` is matched against the checkpoint's `witnessKeyId` exactly.
 */
export interface OrgReadCosignerKey {
  keyId: string;
  publicKey: string;
}

export interface VerifyOrgReadOptions extends Pick<VerifyExportOptions, 'publicKeys' | 'trustAnchors' | 'distrustedKeys'> {
  /**
   * The witness keys, `{ [witnessKeyId]: base64 SPKI DER }` or
   * `[{ keyId, publicKey }]`. Take them from the witness, not from the
   * Server: the Server stores whatever it is given as `witnessKeyId` and
   * `witnessSignature`. A co-signature under a key given here is verified
   * over the checkpoint's COSE_Sign1 bytes (the bytes `coseSign1Base64`
   * decodes to), with the signature read as hex or base64. A key that is not
   * SPKI DER base64 throws `TypeError`.
   */
  cosignerKeys?: Readonly<Record<string, string>> | ReadonlyArray<OrgReadCosignerKey>;
  /**
   * Fail a checkpoint that carries no co-signature verified under a key in
   * `cosignerKeys` (TENANT_CHECKPOINT_COSIGNATURE_INVALID). For a witness
   * that co-signs every tree head: a Server that served one without the
   * co-signature is then a finding.
   */
  requireCosignature?: boolean;
}

// --- Results ---

/** Where a finding sits: a tree head by its tree size, a leaf by its index. */
export interface OrgReadFinding {
  code: FailureCode;
  detail: string;
  treeSize?: number;
  leafIndex?: number;
}

/**
 * What a witness co-signature showed. `absent`: the checkpoint carries none.
 * `verified`: it verifies under the key `cosignerKeys` gives for its
 * `witnessKeyId`. `no_key`: no key was given for that id, so it was not
 * checked. `failed`: it does not verify under that key, or was required and
 * is missing or unchecked. `not_checked`: the key's algorithm could not be
 * computed here.
 */
export interface OrgReadCosignatureReport {
  state: 'absent' | 'verified' | 'no_key' | 'failed' | 'not_checked';
  witnessKeyId: string | null;
  witnessCosignedAt: string | null;
  /** The encoding the signature verified in, when it did. */
  encoding?: 'hex' | 'base64';
  detail: string;
}

/**
 * What one tree head showed. `verified`: its claim matches its fields and its
 * signature verifies inside its key's window. `unsigned`: written before the
 * install signed, which proves nothing about who wrote it. `failed`: a
 * finding. `not_checked`: its signature could not be computed here.
 */
export interface OrgReadCheckpointReport {
  id: string | null;
  orgId: string | null;
  treeSize: number | null;
  rootHash: string | null;
  signingKeyId: string | null;
  /** The signed CWT iat, whole seconds, or null when the claim does not decode. */
  signedIat: number | null;
  state: 'verified' | 'unsigned' | 'failed' | 'not_checked';
  cosignature: OrgReadCosignatureReport;
}

interface ResultBase {
  valid: boolean;
  /**
   * `trusted`, `unanchored`, `unverifiable` or `failed`, as every verifier in
   * this package reads them: `trusted` only when a signature verified under a
   * key the caller's `trustAnchors` anchor.
   */
  verdict: Verdict;
  /** The first finding that is not a check this host or build could not compute. */
  brokenAt?: OrgReadFinding;
  findings: OrgReadFinding[];
  keyTrust: KeyTrustReport;
  uncomputable: Uncomputable;
  /** Present only below the Node.js floor: see `belowFloorNotice`. */
  runtime?: RuntimeBelowFloor;
}

export interface VerifyOrgReadCheckpointResult extends ResultBase {
  checkpoint: OrgReadCheckpointReport;
}

/** What the leaf a proof was walked for showed. */
export interface OrgReadLeafReport {
  leafIndex: number | null;
  /** The leaf hash the path was walked from. */
  leafHash: string | null;
  /**
   * `envelope`: a dump row, whose hash was recomputed from its envelope bytes.
   * `entry`: a row of `GET /v1/audit/org-reads`, which carries the hash and
   * not the envelope. `proof`: no leaf was given; the proof's own leafHash.
   */
  source: 'envelope' | 'entry' | 'proof';
  /**
   * The leaf's own signature, when its envelope was given: `failed` when it
   * was computed and does not verify, or verifies outside its key's window;
   * `not_checked` when no envelope was given, this host cannot compute it, or
   * the leaf failed before it was reached (its bytes do not hash to its leaf
   * hash, its claim does not match its row, or its key is not given or not
   * anchored).
   */
  signature: 'verified' | 'unsigned' | 'failed' | 'not_checked';
  /** True when the leaf's columns were held to its signed claim (an envelope was given). */
  fieldsBound: boolean;
}

export interface VerifyOrgReadProofResult extends ResultBase {
  checkpoint: OrgReadCheckpointReport;
  leaf: OrgReadLeafReport;
  /** `included`: the path walks the leaf hash at its index to the checkpoint's signed root. */
  inclusion: 'included' | 'failed';
}

/** One tree head of a walk, against the leaves the walk holds. */
export interface OrgReadListedCheckpoint extends OrgReadCheckpointReport {
  source: string;
  /**
   * `root_recomputed`: the walk holds leaves 0 to treeSize - 1 and their root
   * is the signed one. `root_mismatch`: it is not. `not_comparable`: the walk
   * does not hold all of those leaves (or the tree head failed first).
   */
  leaves: 'root_recomputed' | 'root_mismatch' | 'not_comparable';
  detail: string;
}

export interface VerifyOrgReadLogResult extends ResultBase {
  orgId: string | null;
  /**
   * The leaves given: how many, the first and last index, how many carried
   * their envelope (dump rows), and how many of those were signed and
   * verified. `fromZero` is true when the first index is 0, which is what a
   * root can be recomputed from.
   */
  leaves: { held: number; firstIndex: number | null; lastIndex: number | null; fromZero: boolean; withEnvelope: number; signed: number };
  checkpoints: OrgReadListedCheckpoint[];
  /**
   * How far the leaves are held by something signed: the largest tree head
   * whose root was recomputed from them, or `listing` when none was. Leaves
   * above `treeSize` are held by the listing alone, which is unsigned.
   */
  heldTo: { by: 'signed_checkpoint' | 'listing'; treeSize: number; checkpointId: string | null; detail: string };
  /** True only when every leaf carried its envelope: a listing's columns are bound to nothing signed. */
  fieldsBound: boolean;
}

// --- Detection ---

const HEX64 = /^[0-9a-f]{64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isCheckpoint(v: unknown): v is Record<string, unknown> {
  return isRecord(v) && typeof v['coseSign1Base64'] === 'string' && 'treeSize' in v && 'rootHash' in v;
}

function isProof(v: unknown): v is Record<string, unknown> {
  return isRecord(v) && Array.isArray(v['path']) && 'leafIndex' in v && 'leafHash' in v && 'rootHash' in v && !('coseSign1Base64' in v);
}

function isEntry(v: unknown): v is Record<string, unknown> {
  return isRecord(v) && 'leafIndex' in v && 'leafHash' in v && 'recordId' in v;
}

function isDumpRow(v: unknown): v is Record<string, unknown> {
  return isRecord(v) && 'leaf_index' in v && 'leaf_hash' in v && 'cose_sign1' in v;
}

/**
 * Which read-log document a parsed JSON value is, or null:
 * `org-read-checkpoint` (one tree head, or the cosign response),
 * `org-read-checkpoints` (a page of the checkpoint listing),
 * `org-read-proof`, `org-read-entries` (a page of `GET /v1/audit/org-reads`),
 * `org-read-entry` (one row of it, or a dump's `org_admin_reads` row).
 */
export function orgReadDocumentKind(
  value: unknown,
): 'org-read-checkpoint' | 'org-read-checkpoints' | 'org-read-proof' | 'org-read-entries' | 'org-read-entry' | null {
  if (isCheckpoint(value)) return 'org-read-checkpoint';
  if (isProof(value)) return 'org-read-proof';
  if (isEntry(value) || isDumpRow(value)) return 'org-read-entry';
  if (isRecord(value) && Array.isArray(value['data'])) {
    const rows = value['data'];
    if ('checkpointing' in value && rows.every(isCheckpoint)) return 'org-read-checkpoints';
    if (rows.length > 0 && rows.every(isCheckpoint)) return 'org-read-checkpoints';
    if (rows.length > 0 && rows.every((r) => isEntry(r) || isDumpRow(r))) return 'org-read-entries';
  }
  return null;
}

// --- Shared judging ---

const OPTIONS = ['publicKeys', 'trustAnchors', 'distrustedKeys', 'cosignerKeys', 'requireCosignature'] as const satisfies ReadonlyArray<keyof VerifyOrgReadOptions>;
const UNSUPPORTED: FailureCode = 'CHAIN_UNSUPPORTED_ALGORITHM';

interface Context extends SuppliedKeyContext {
  cosigners: ReadonlyMap<string, string>;
  requireCosignature: boolean;
}

function contextOf(fn: string, options: VerifyOrgReadOptions): Context {
  assertKnownOptions(fn, options, OPTIONS);
  if (options.requireCosignature !== undefined && typeof options.requireCosignature !== 'boolean') {
    throw new TypeError(`${fn}: requireCosignature must be a boolean.`);
  }
  return {
    ...suppliedKeyContext(fn, options),
    cosigners: cosignerRegistry(fn, options.cosignerKeys),
    requireCosignature: options.requireCosignature === true,
  };
}

function cosignerRegistry(fn: string, given: VerifyOrgReadOptions['cosignerKeys']): Map<string, string> {
  const out = new Map<string, string>();
  if (given === undefined) return out;
  const entries: Array<[unknown, unknown]> = Array.isArray(given)
    ? (given as ReadonlyArray<unknown>).map((e) => (isRecord(e) ? [e['keyId'], e['publicKey']] : [undefined, undefined]))
    : isRecord(given) ? Object.entries(given) : [];
  if (!Array.isArray(given) && !isRecord(given)) {
    throw new TypeError(`${fn}: cosignerKeys must be { [witnessKeyId]: base64 SPKI DER } or [{ keyId, publicKey }].`);
  }
  entries.forEach(([keyId, publicKey], i) => {
    if (typeof keyId !== 'string' || keyId === '' || typeof publicKey !== 'string') {
      throw new TypeError(`${fn}: cosignerKeys entry ${i} is not { keyId: string, publicKey: base64 SPKI DER }.`);
    }
    if (resolveKeyAlgorithmOrHostRefused(publicKey) === 'unparseable') {
      throw new TypeError(`${fn}: cosignerKeys entry ${JSON.stringify(keyId)} is not a public key (SPKI DER, base64).`);
    }
    out.set(keyId, publicKey);
  });
  return out;
}

/**
 * How far before the signed iat the time the Server stamps on a read-log row
 * (`read_at`, `checkpoint_at`) may fall: the same clock skew a key window
 * allows. The Server signs the claim at its own clock and the database stamps
 * the column when it writes the row, after it signed (a batch read signs
 * every leaf before it writes any), so the stamp may run seconds past the
 * iat and is never earlier, beyond the two clocks' skew.
 */
export const READ_LOG_STAMP_SKEW_SECONDS = KEY_WINDOW_CLOCK_SKEW_SECONDS;

/**
 * Hold the time the Server stamped on a read-log row (`read_at` of a leaf,
 * `checkpointAt` of a tree head) to the claim's signed iat: the stamp is not
 * earlier than the iat by more than {@link READ_LOG_STAMP_SKEW_SECONDS}. The
 * reason it is not held, or null. The dump verifier holds a dump's rows to the
 * same rule.
 */
export function readLogStampDisagreement(field: string, signedIat: unknown, stamped: unknown): string | null {
  const ms = typeof stamped === 'string' ? rfc3339Ms(stamped) : Number.NaN;
  if (Number.isNaN(ms)) return `the served ${field} ${JSON.stringify(stamped ?? null)} is not an RFC 3339 instant`;
  if (typeof signedIat !== 'number' || !Number.isSafeInteger(signedIat)) return `the signed iat ${JSON.stringify(signedIat ?? null)} is not a whole number of seconds`;
  if (Math.floor(ms / 1000) >= signedIat - READ_LOG_STAMP_SKEW_SECONDS) return null;
  return `the served ${field} ${String(stamped)} is more than ${READ_LOG_STAMP_SKEW_SECONDS} seconds before the signed iat ${signedIat} (${new Date(signedIat * 1000).toISOString()}), and the Server stamps it when it writes the row, after it signs the claim`;
}

function firstDisagreement(fields: Array<[string, unknown, unknown]>): string | null {
  for (const [field, signed, served] of fields) {
    if (signed !== served) return `the signed ${field} ${JSON.stringify(signed ?? null)} is not the served ${JSON.stringify(served ?? null)}`;
  }
  return null;
}

function bytesOf(base64: unknown): Buffer {
  return typeof base64 === 'string' ? Buffer.from(base64, 'base64') : Buffer.alloc(0);
}

/** The signature bytes a witness's text can denote: hex when it reads as hex, base64 (either alphabet) when it reads as that. */
function witnessSignatureCandidates(text: string): Array<{ encoding: 'hex' | 'base64'; bytes: Uint8Array }> {
  const out: Array<{ encoding: 'hex' | 'base64'; bytes: Uint8Array }> = [];
  const t = text.trim();
  if (/^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0) out.push({ encoding: 'hex', bytes: Buffer.from(t, 'hex') });
  if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) out.push({ encoding: 'base64', bytes: Buffer.from(t.replaceAll('-', '+').replaceAll('_', '/'), 'base64') });
  return out;
}

/** An ECDSA signature in DER (SEQUENCE of two INTEGERs) as raw r||s of `half` bytes each; null when it is not one. */
function derToRaw(sig: Uint8Array, half: number): Uint8Array | null {
  const b = Buffer.from(sig);
  let at = 0;
  if (b[at++] !== 0x30) return null;
  let len = b[at++] ?? 0;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n !== 1) return null;
    len = b[at++] ?? 0;
  }
  if (at + len !== b.length) return null;
  const parts: Buffer[] = [];
  for (let i = 0; i < 2; i++) {
    if (b[at++] !== 0x02) return null;
    const l = b[at++] ?? 0;
    let v = b.subarray(at, at + l);
    at += l;
    while (v.length > half && v[0] === 0) v = v.subarray(1);
    if (v.length > half) return null;
    parts.push(Buffer.concat([Buffer.alloc(half - v.length), v]));
  }
  return at === b.length ? Buffer.concat(parts) : null;
}

const ECDSA_HALF: Readonly<Record<string, number>> = { ES256: 32, ES384: 48 };

/**
 * Judge a witness co-signature: over the checkpoint's COSE_Sign1 bytes, under
 * the key the caller gave for its `witnessKeyId`. A key whose algorithm this
 * host or build cannot compute leaves it `not_checked`, never verified and
 * never failed.
 */
function judgeCosignature(cp: Record<string, unknown>, envelope: Uint8Array, ctx: Context): { report: OrgReadCosignatureReport; finding?: string; uncomputableFinding?: boolean; uncomputable: boolean } {
  const witnessKeyId = typeof cp['witnessKeyId'] === 'string' ? cp['witnessKeyId'] : null;
  const witnessCosignedAt = typeof cp['witnessCosignedAt'] === 'string' ? cp['witnessCosignedAt'] : null;
  const signature = typeof cp['witnessSignature'] === 'string' ? cp['witnessSignature'] : null;
  const report = (state: OrgReadCosignatureReport['state'], detail: string, encoding?: 'hex' | 'base64'): OrgReadCosignatureReport => ({
    state, witnessKeyId, witnessCosignedAt, ...(encoding !== undefined ? { encoding } : {}), detail,
  });
  const required = (r: OrgReadCosignatureReport, why: string) => (ctx.requireCosignature
    ? { report: { ...r, state: 'failed' as const }, finding: `${why}, and requireCosignature was given.`, uncomputable: false }
    : { report: r, uncomputable: false });
  if (signature === null && witnessKeyId === null) {
    return required(report('absent', 'The checkpoint carries no witness co-signature.'), 'The checkpoint carries no witness co-signature');
  }
  if (signature === null || witnessKeyId === null) {
    return { report: report('failed', 'The checkpoint carries one of witnessKeyId and witnessSignature without the other; the Server stores both together.'), finding: 'The checkpoint carries one of witnessKeyId and witnessSignature without the other; the Server stores both together.', uncomputable: false };
  }
  const key = ctx.cosigners.get(witnessKeyId);
  if (key === undefined) {
    return required(
      report('no_key', `Co-signed by witness key ${JSON.stringify(witnessKeyId)}, which cosignerKeys does not give, so the co-signature was not checked.`),
      `The co-signature is under witness key ${JSON.stringify(witnessKeyId)}, which cosignerKeys does not give`,
    );
  }
  const alg = resolveKeyAlgorithmOrHostRefused(key);
  if (typeof alg !== 'object' || !alg.verifiable || !runtimeCanCompute(alg)) {
    const name = typeof alg === 'object' ? alg.name : 'an algorithm this build does not recognize';
    const detail = `The co-signature under witness key ${JSON.stringify(witnessKeyId)} could NOT BE CHECKED: its key is ${name}, which ${typeof alg === 'object' && alg.verifiable ? 'this host runtime refused to compute' : 'this verifier build cannot compute'}. It is neither verified nor refuted.`;
    // Required, it is a check this host could not compute: never a pass, never tamper.
    return { report: report('not_checked', detail), ...(ctx.requireCosignature ? { finding: detail, uncomputableFinding: true } : {}), uncomputable: true };
  }
  for (const candidate of witnessSignatureCandidates(signature)) {
    const half = ECDSA_HALF[alg.name];
    const forms = half === undefined ? [candidate.bytes] : [candidate.bytes, derToRaw(candidate.bytes, half)].filter((f): f is Uint8Array => f !== null);
    if (forms.some((f) => verifySignatureBytes(key, envelope, f))) {
      return { report: report('verified', `The co-signature verifies under witness key ${JSON.stringify(witnessKeyId)} (${alg.name}) over the checkpoint's COSE_Sign1 bytes.`, candidate.encoding), uncomputable: false };
    }
  }
  const detail = `The co-signature does not verify under witness key ${JSON.stringify(witnessKeyId)} (${alg.name}) over the checkpoint's COSE_Sign1 bytes, read as hex or base64.`;
  return { report: report('failed', detail), finding: detail, uncomputable: false };
}

interface CheckpointJudgement {
  report: OrgReadCheckpointReport;
  finding?: OrgReadFinding;
  /** A further finding on the co-signature, after the tree head's own. */
  cosignFinding?: OrgReadFinding;
  anchored: number;
  uncomputable: number;
  /** The signed root, when the claim decoded and matched. */
  signedRoot: string | null;
}

/**
 * Hold one tree head to its fields and its key, in the order the dump's read
 * log is held: its claim against the fields served beside it, then unsigned
 * after signing began, the key and the walk's verdict on it, the signature,
 * and the key's window at the time served beside it, as the Server's own scan
 * places a tree head (the claim binds that time to the signed iat, to the
 * second).
 */
function judgeCheckpoint(cp: Record<string, unknown>, ctx: Context, label: string): CheckpointJudgement {
  const id = typeof cp['id'] === 'string' ? cp['id'] : null;
  const orgId = typeof cp['orgId'] === 'string' ? cp['orgId'] : null;
  const treeSize = Number.isSafeInteger(cp['treeSize']) && (cp['treeSize'] as number) >= 0 ? cp['treeSize'] as number : null;
  const rootHash = typeof cp['rootHash'] === 'string' ? cp['rootHash'] : null;
  const signingKeyId = typeof cp['signingKeyId'] === 'string' ? cp['signingKeyId'] : null;
  const envelope = bytesOf(cp['coseSign1Base64']);
  const claim: SignedClaim | null = decodeSignedClaim(envelope);
  const base: OrgReadCheckpointReport = {
    id, orgId, treeSize, rootHash, signingKeyId, signedIat: claim?.iat ?? null, state: 'failed',
    cosignature: { state: 'absent', witnessKeyId: null, witnessCosignedAt: null, detail: 'Not read: the tree head failed first.' },
  };
  const at = treeSize ?? 0;
  const fail = (code: FailureCode, detail: string, uncomputable = 0): CheckpointJudgement => ({
    report: { ...base, state: code === UNSUPPORTED ? 'not_checked' : 'failed' },
    finding: { code, detail: `${label}: ${detail}`, treeSize: at },
    anchored: 0,
    uncomputable,
    signedRoot: null,
  });
  if (treeSize === null) return fail('TENANT_CHECKPOINT_CLAIM_MISMATCH', `treeSize ${JSON.stringify(cp['treeSize'] ?? null)} is not a non-negative integer.`);
  if (rootHash === null || !HEX64.test(rootHash)) return fail('TENANT_CHECKPOINT_CLAIM_MISMATCH', `rootHash ${JSON.stringify(cp['rootHash'] ?? null)} is not 64 lowercase hex characters.`);
  if (cp['signingKeyId'] !== null && signingKeyId === null) return fail('TENANT_CHECKPOINT_CLAIM_MISMATCH', 'signingKeyId is neither a key id nor null.');
  const range = isRecord(claim?.predicate['range']) ? claim.predicate['range'] : undefined;
  const disagreement = claim === null
    ? 'coseSign1Base64 does not decode as a signed AGLedger claim'
    : firstDisagreement([
        ['predicateType', claim.predicateType, VAULT_CHECKPOINT_PREDICATE_TYPE],
        ['position', claim.position, treeSize],
        ['count', claim.predicate['count'], treeSize],
        ['range.start', range?.['start'], 0],
        ['range.end', range?.['end'], treeSize > 0 ? treeSize - 1 : 0],
        ['chain_tip_hash', claim.predicate['chain_tip_hash'], `sha256:${rootHash}`],
        ['subject digest', claim.subjectSha256, rootHash],
        ['kid', claim.kid, signingKeyId ?? UNSIGNED_KID],
        ['sub (the log)', claim.sub, cp['logId']],
        ['sub (the org)', claim.sub, orgId],
      ]) ?? readLogStampDisagreement('checkpointAt', claim.iat, cp['checkpointAt']);
  if (disagreement !== null) return fail('TENANT_CHECKPOINT_CLAIM_MISMATCH', `the tree head's claim does not match its fields: ${disagreement}.`);
  const cosign = judgeCosignature(cp, envelope, ctx);
  const withCosign = (j: CheckpointJudgement): CheckpointJudgement => ({
    ...j,
    report: { ...j.report, cosignature: cosign.report },
    uncomputable: j.uncomputable + (cosign.uncomputable ? 1 : 0),
    ...(cosign.finding !== undefined
      ? { cosignFinding: { code: cosign.uncomputableFinding === true ? UNSUPPORTED : 'TENANT_CHECKPOINT_COSIGNATURE_INVALID', detail: `${label}: ${cosign.finding}`, treeSize } }
      : {}),
  });
  if (signingKeyId === null) {
    if (writtenWhileSigning(cp['checkpointAt'], ctx.signingSince)) {
      return fail('TENANT_CHECKPOINT_UNSIGNED', `the tree head has no signingKeyId but was written ${String(cp['checkpointAt'])}, at or after the earliest signing key activation ${String(ctx.signingSince)}.`);
    }
    return withCosign({ report: { ...base, state: 'unsigned' }, anchored: 0, uncomputable: 0, signedRoot: rootHash });
  }
  const key: VerificationKey | undefined = ctx.keys.get(signingKeyId);
  if (key === undefined) {
    return fail('CHAIN_SIGNATURE_MISSING_KEY', `signingKeyId "${signingKeyId}" is not among the keys given (publicKeys: the /v1/verification-keys document).`);
  }
  if (key.trust === 'unanchored') {
    return fail('TENANT_CHECKPOINT_KEY_UNANCHORED', `key ${key.keyId} is given, but no signed key statement links it to a trust anchor.`);
  }
  // In the order the Server's scan and the dump verifier judge a signed row:
  // a signature that fails on its own bytes, then the key's window at the
  // time served beside it (held above to the signed iat),
  // and only then a signature this host could not compute.
  const outcome = verifyCoseSign1(envelope, key.spkiBase64);
  if (outcome !== 'ok' && outcome !== 'unsupported-key-algorithm') {
    return fail('TENANT_CHECKPOINT_SIGNATURE_INVALID', `the tree head's COSE_Sign1 signature does not verify under key ${key.keyId} (${outcome}).`);
  }
  const placed = placeInKeyWindow(key, cp['checkpointAt'], 'Tree head');
  if (placed.placement === 'not-yet-active') return fail('TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE', placed.detail);
  if (placed.placement === 'expired') return fail('TENANT_CHECKPOINT_KEY_EXPIRED', placed.detail);
  if (placed.placement === 'unplaceable') return fail('CHAIN_MALFORMED_ENTRY', placed.detail);
  if (key.trust === 'undecided') {
    return fail(UNSUPPORTED, `the signature could NOT BE CHECKED. Key ${key.keyId} is reached only through a key statement signed under an algorithm this host cannot compute.`, 1);
  }
  if (outcome === 'unsupported-key-algorithm') {
    return fail(UNSUPPORTED, `the tree head's signature could NOT BE CHECKED: key ${key.keyId} commits to an algorithm this host cannot compute.`, 1);
  }
  return withCosign({ report: { ...base, state: 'verified' }, anchored: 1, uncomputable: 0, signedRoot: rootHash });
}

/** A leaf as the walk and the proof read it, whichever document it came from. */
interface LeafView {
  index: number | null;
  hash: string | null;
  orgId: string | null;
  source: string;
  /** The dump row, when the leaf carried its envelope. */
  row: Record<string, unknown> | null;
  /** The listing row, when the leaf came from `GET /v1/audit/org-reads`. */
  entry: Record<string, unknown> | null;
}

function leafView(raw: unknown, source: string): LeafView {
  if (isDumpRow(raw)) {
    return {
      index: Number.isSafeInteger(raw['leaf_index']) ? raw['leaf_index'] as number : null,
      hash: typeof raw['leaf_hash'] === 'string' ? raw['leaf_hash'] : null,
      orgId: typeof raw['org_id'] === 'string' ? raw['org_id'] : null,
      source,
      row: raw,
      entry: null,
    };
  }
  if (isEntry(raw)) {
    return {
      index: Number.isSafeInteger(raw['leafIndex']) ? raw['leafIndex'] as number : null,
      hash: typeof raw['leafHash'] === 'string' ? raw['leafHash'] : null,
      orgId: typeof raw['orgId'] === 'string' ? raw['orgId'] : null,
      source,
      row: null,
      entry: raw,
    };
  }
  throw new TypeError(`${source} is not a read-log leaf: a row of GET /v1/audit/org-reads ({ leafIndex, leafHash, recordId, ... }) or of a dump's org_admin_reads ({ leaf_index, leaf_hash, cose_sign1, ... }).`);
}

/** The person a leaf signs as `predicate.on_behalf_of.oidc`, as `iss`/`sub` (each null when absent). */
function signedReader(claim: SignedClaim): { iss: string | null; sub: string | null } {
  const onBehalfOf = claim.predicate['on_behalf_of'];
  const oidc = isRecord(onBehalfOf) ? onBehalfOf['oidc'] : undefined;
  return {
    iss: isRecord(oidc) && typeof oidc['iss'] === 'string' ? oidc['iss'] : null,
    sub: isRecord(oidc) && typeof oidc['sub'] === 'string' ? oidc['sub'] : null,
  };
}

interface LeafJudgement {
  signature: OrgReadLeafReport['signature'];
  finding?: OrgReadFinding;
  anchored: number;
  uncomputable: number;
}

/**
 * Hold a leaf that carries its envelope to it, as the dump's read log is
 * held: the leaf hash recomputed from the envelope bytes, the signed claim
 * against the row (position, the previous leaf's hash where the walk holds
 * it, record, subject digest, and the read's context, filter, export batch,
 * reader key, org and time), the signature and its key's window at the
 * row's time, and the signed reader against the row's OIDC columns.
 */
/** A leaf failed with one of these had its signature computed, and it did not hold. */
const SIGNATURE_FAILED: ReadonlySet<FailureCode> = new Set<FailureCode>(['TENANT_READ_SIGNATURE_INVALID', 'TENANT_READ_KEY_NOT_YET_ACTIVE', 'TENANT_READ_KEY_EXPIRED']);

function judgeLeafEnvelope(leaf: LeafView, previousHash: string | null | undefined, ctx: Context, mustSign: { signedBefore: boolean }): LeafJudgement {
  const row = leaf.row as Record<string, unknown>;
  const i = leaf.index ?? 0;
  const label = `${leaf.source} (leaf ${i})`;
  // `failed` only once the signature was computed: a leaf whose bytes, claim
  // or key fail first never reaches it, and its signature is `not_checked`.
  const fail = (code: FailureCode, detail: string, uncomputable = 0): LeafJudgement => ({
    signature: SIGNATURE_FAILED.has(code) ? 'failed' : 'not_checked',
    finding: { code, detail: `${label}: ${detail}`, leafIndex: i },
    anchored: 0,
    uncomputable,
  });
  const bytes = bytesOf(row['cose_sign1']);
  if (leaf.hash === null || orgReadLeafHash(bytes) !== leaf.hash) {
    return fail('TENANT_READ_LEAF_HASH_MISMATCH', 'the RFC 9162 leaf hash of cose_sign1, sha256(0x00 || bytes), is not the leaf_hash served beside it.');
  }
  const claim = decodeSignedClaim(bytes);
  const parts = decodeCoseSign1(bytes);
  const actor = parts === null ? null : extractActorClaim(parts.protectedBstr);
  const traces = isRecord(claim?.predicate['traces']) ? claim.predicate['traces'] : {};
  const callerKeyId = typeof row['caller_key_id'] === 'string' ? row['caller_key_id'].toLowerCase() : null;
  const readerKeyId = callerKeyId === null ? null : uuidSubjectDigest(callerKeyId)?.slice(0, 32) ?? null;
  const disagreement = claim === null
    ? 'cose_sign1 does not decode as a signed AGLedger claim'
    : firstDisagreement([
        ['position', claim.position, i + 1],
        ...(previousHash !== undefined ? [['previous_hash', claim.previousHash, previousHash] as [string, unknown, unknown]] : []),
        ['record_id', claim.predicate['record_id'], row['record_id']],
        ['subject digest', claim.subjectSha256, uuidSubjectDigest(row['record_id'])],
        ['read_context', traces['read_context'], row['read_context']],
        ['filter_applied', traces['filter_applied'], row['filter_applied']],
        ['export_batch_id', traces['export_batch_id'] ?? null, row['export_batch_id'] ?? null],
        ['reader_key_id', claim.predicate['reader_key_id'], readerKeyId],
        ['actor key_id', actor?.key_id, callerKeyId],
        // An agent's leaf signs the agent as its owner, so its org is not in
        // the signed actor; any other reader's owner is the org the log is of.
        ...(actor?.role === 'agent'
          ? []
          : [['actor owner_id (the org)', actor?.owner_id, typeof row['org_id'] === 'string' ? row['org_id'].toLowerCase() : row['org_id']] as [string, unknown, unknown]]),
      ]) ?? readLogStampDisagreement('read_at', claim.iat, row['read_at']);
  if (disagreement !== null) return fail('TENANT_READ_CLAIM_MISMATCH', `the leaf's claim does not match its row: ${disagreement}.`);
  const signed = claim as SignedClaim;
  const oidcGiven = row['actor_oidc_iss'] !== undefined || row['actor_oidc_sub'] !== undefined;
  const reader = signedReader(signed);
  const oidc = oidcGiven && ((row['actor_oidc_iss'] ?? null) !== reader.iss || (row['actor_oidc_sub'] ?? null) !== reader.sub)
    ? `row actor_oidc_iss/sub (${JSON.stringify(row['actor_oidc_iss'] ?? null)}/${JSON.stringify(row['actor_oidc_sub'] ?? null)}) is not the person the leaf signs as predicate.on_behalf_of.oidc (${String(reader.iss)}/${String(reader.sub)}).`
    : null;
  const kid = signed.kid;
  let judged: LeafJudgement;
  if (kid === UNSIGNED_KID) {
    const why = mustSign.signedBefore
      ? 'follows a signed leaf in the leaves given'
      : writtenWhileSigning(row['read_at'], ctx.signingSince)
        ? `was written ${String(row['read_at'])}, at or after the earliest signing key activation ${String(ctx.signingSince)}`
        : null;
    if (why !== null) return fail('TENANT_READ_LEAF_UNSIGNED', `the leaf is unsigned (kid ${UNSIGNED_KID}) but ${why}.`);
    judged = { signature: 'unsigned', anchored: 0, uncomputable: 0 };
  } else {
    mustSign.signedBefore = true;
    const key = ctx.keys.get(kid);
    if (key === undefined) return fail('CHAIN_SIGNATURE_MISSING_KEY', `leaf kid "${kid}" is not among the keys given (publicKeys: the /v1/verification-keys document).`);
    if (key.trust === 'unanchored') return fail('TENANT_READ_KEY_UNANCHORED', `key ${key.keyId} is given, but no signed key statement links it to a trust anchor.`);
    const outcome = verifyCoseSign1(bytes, key.spkiBase64);
    if (outcome !== 'ok' && outcome !== 'unsupported-key-algorithm') return fail('TENANT_READ_SIGNATURE_INVALID', `the leaf's COSE_Sign1 signature does not verify under key ${key.keyId} (${outcome}).`);
    const placed = placeInKeyWindow(key, row['read_at'], 'Leaf');
    if (placed.placement === 'not-yet-active') return fail('TENANT_READ_KEY_NOT_YET_ACTIVE', placed.detail);
    if (placed.placement === 'expired') return fail('TENANT_READ_KEY_EXPIRED', placed.detail);
    if (placed.placement === 'unplaceable') return fail('CHAIN_MALFORMED_ENTRY', placed.detail);
    if (key.trust === 'undecided') return fail(UNSUPPORTED, `the signature could NOT BE CHECKED. Key ${key.keyId} is reached only through a key statement signed under an algorithm this host cannot compute.`, 1);
    if (outcome === 'unsupported-key-algorithm') return fail(UNSUPPORTED, `the leaf's signature could NOT BE CHECKED: key ${key.keyId} commits to an algorithm this host cannot compute.`, 1);
    judged = { signature: 'verified', anchored: 1, uncomputable: 0 };
  }
  if (oidc !== null) return { ...judged, finding: { code: 'TENANT_READ_OIDC_MISMATCH', detail: `${label}: ${oidc}`, leafIndex: i }, anchored: 0 };
  return judged;
}

/**
 * The verdict, the could-not-compute accounting and the break to name, as
 * `verifyAuditExport` reaches them: a result that would pass had the checks
 * this host refused verified is `unverifiable`; a failed one names its first
 * finding that is not one of those.
 */
function conclude<R extends { valid: boolean; keyTrust: KeyTrustReport; brokenAt?: OrgReadFinding }>(
  self: { valid: boolean; findings: OrgReadFinding[]; uncomputable: number; keyTrust: KeyTrustReport },
  ctx: Context,
  options: VerifyOrgReadOptions,
  again: (options: VerifyOrgReadOptions) => R,
): Pick<ResultBase, 'verdict' | 'uncomputable' | 'brokenAt' | 'runtime'> {
  const { valid, keyTrust, findings } = self;
  const count = self.uncomputable + (ctx.trust?.statements.unverifiable ?? 0);
  const keysHere = [...ctx.publicKeys, ...ctx.cosigners.values()];
  const algorithms = count === 0 ? [] : uncomputableAlgorithms(keysHere);
  const computableAnchor = (): boolean => hasComputableAnchor(options.trustAnchors ?? [], ctx.publicKeys);
  const { trustAnchors: _pinned, distrustedKeys: _distrusted, ...unpinned } = options;
  let rerun: R | null = null;
  let pinUnmet = false;
  const verdict: Verdict = isVerifyingAsIfHostComputed()
    ? (valid ? 'unanchored' : 'failed')
    : unverifiableVerdict(
      { valid, uncomputable: { count, algorithms }, passesIfComputed: () => {
        rerun = verifyAsIfHostComputed(() => again(options), { statements: !computableAnchor() });
        if (rerun.valid) return true;
        pinUnmet = !computableAnchor() && pinReachesNoKey(rerun.keyTrust)
          && !again(unpinned).valid
          && verifyAsIfHostComputed(() => again(unpinned).valid);
        return pinUnmet;
      } },
      () => verdictOf({ valid, keyTrust }, () => again(unpinned).valid, (trustAnchors) => again({ ...options, trustAnchors }).valid),
    );
  const codes = findings.map((f) => f.code);
  const uncomputable: Uncomputable = {
    count,
    algorithms,
    consequences: verdict === 'unverifiable' ? [...new Set(codes.filter((c) => c !== UNSUPPORTED))] : [],
    ...(verdict === 'unverifiable'
      ? computableAnchor()
        ? { assumed: 'data' as const }
        : { assumed: 'data-and-key-statements' as const, anchorAlgorithms: anchorAlgorithms(options.trustAnchors ?? [], ctx.publicKeys), ...(pinUnmet ? { pinUnmet: true as const } : {}) }
      : {}),
  };
  const first = findings[0];
  const rerunBreak = (rerun as R | null)?.brokenAt;
  const brokenAt = verdict === 'failed' && first?.code === UNSUPPORTED
    ? findings.find((f) => f.code !== UNSUPPORTED) ?? (rerunBreak !== undefined && rerunBreak.code !== UNSUPPORTED ? rerunBreak : undefined) ?? first
    : first;
  const belowFloor = runtimeBelowFloor();
  return {
    verdict,
    uncomputable,
    ...(brokenAt !== undefined ? { brokenAt } : {}),
    ...(belowFloor !== null ? { runtime: belowFloor } : {}),
  };
}

function keyFindings(ctx: Context): OrgReadFinding[] {
  return ctx.walkReport.findings.map((f) => ({ code: f.code, detail: f.detail }));
}

function asCheckpoint(fn: string, value: unknown, what = 'checkpoint'): Record<string, unknown> {
  if (!isCheckpoint(value)) {
    throw new TypeError(`${fn}: the ${what} is not a read-log checkpoint: GET /v1/audit/org-reads/checkpoints/{id} ({ id, orgId, treeSize, rootHash, checkpointAt, logId, coseSign1Base64, signingKeyId, witnessSignature, witnessKeyId, witnessCosignedAt }).`);
  }
  return value;
}

// --- The three readers ---

/**
 * Verify one signed tree head of the read log offline. Its envelope must
 * decode, its signed claim must match the fields served beside it (tree
 * size, root, org, log, kid, time), its signature must verify under the key
 * `publicKeys` gives for its `signingKeyId` (walked from `trustAnchors` when
 * given, `distrustedKeys` applied), inside that key's window at its
 * `checkpointAt`, which is not earlier than the signed iat beyond the clock
 * skew {@link READ_LOG_STAMP_SKEW_SECONDS} allows. A
 * witness co-signature is verified under `cosignerKeys`.
 *
 * Throws `TypeError` when the input is not a checkpoint document, and on a
 * malformed option.
 */
export function verifyOrgReadCheckpoint(checkpoint: OrgReadCheckpointInput, options: VerifyOrgReadOptions = {}): VerifyOrgReadCheckpointResult {
  const fn = 'verifyOrgReadCheckpoint';
  const ctx = contextOf(fn, options);
  const cp = asCheckpoint(fn, checkpoint);
  const judged = judgeCheckpoint(cp, ctx, `Checkpoint ${JSON.stringify(cp['id'] ?? null)} at tree size ${JSON.stringify(cp['treeSize'] ?? null)}`);
  const findings = [
    ...(judged.finding !== undefined ? [judged.finding] : []),
    ...keyFindings(ctx),
    ...(judged.cosignFinding !== undefined ? [judged.cosignFinding] : []),
  ];
  const valid = findings.length === 0;
  const keyTrust = settleKeyTrust(ctx.walkReport, judged.anchored);
  const settled = conclude({ valid, findings, uncomputable: judged.uncomputable, keyTrust }, ctx, options, (o) => verifyOrgReadCheckpoint(checkpoint, o));
  return { valid, ...settled, findings, keyTrust, checkpoint: judged.report };
}

/**
 * Verify an inclusion proof offline: the tree head it is for (as
 * `verifyOrgReadCheckpoint` does), the proof's tree size and root against
 * that tree head's, and the RFC 9162 audit path from the leaf hash at the
 * leaf's index to the signed root.
 *
 * `leaf` is what the path is walked from. A dump's `org_admin_reads` row
 * carries the envelope: its hash is recomputed from the bytes, and its claim
 * and signature are held to its row, so its columns are bound. A row of
 * `GET /v1/audit/org-reads` carries the hash alone: the hash is walked, and
 * its other columns are bound to nothing signed. Without a leaf, the proof's
 * own `leafHash` is walked, which establishes only that some leaf with that
 * hash sits at that index.
 */
export function verifyOrgReadProof(
  proof: OrgReadProofInput,
  checkpoint: OrgReadCheckpointInput,
  leaf?: OrgReadEntryInput | OrgReadDumpRow | null,
  options: VerifyOrgReadOptions = {},
): VerifyOrgReadProofResult {
  const fn = 'verifyOrgReadProof';
  const ctx = contextOf(fn, options);
  if (!isProof(proof)) {
    throw new TypeError(`${fn}: the proof is not GET /v1/audit/org-reads/checkpoints/{id}/proof ({ leafIndex, leafHash, treeSize, rootHash, path }).`);
  }
  const cp = asCheckpoint(fn, checkpoint);
  const view = leaf === undefined || leaf === null ? null : leafView(leaf, 'leaf');
  const judged = judgeCheckpoint(cp, ctx, `Checkpoint ${JSON.stringify(cp['id'] ?? null)} at tree size ${JSON.stringify(cp['treeSize'] ?? null)}`);
  const findings: OrgReadFinding[] = judged.finding !== undefined ? [judged.finding] : [];
  let anchored = judged.anchored;
  let uncomputable = judged.uncomputable;
  const p = proof as unknown as Record<string, unknown>;
  const index = Number.isSafeInteger(p['leafIndex']) ? p['leafIndex'] as number : null;
  const proofFail = (detail: string): void => {
    findings.push({ code: 'TENANT_READ_PROOF_INVALID', detail: `Proof for leaf ${String(p['leafIndex'])}: ${detail}`, ...(index !== null ? { leafIndex: index } : {}) });
  };
  let leafReport: OrgReadLeafReport = {
    leafIndex: index,
    leafHash: typeof p['leafHash'] === 'string' ? p['leafHash'] : null,
    source: 'proof',
    signature: 'not_checked',
    fieldsBound: false,
  };
  let walkFrom = leafReport.leafHash;
  if (view !== null) {
    leafReport = { leafIndex: view.index, leafHash: view.hash, source: view.row !== null ? 'envelope' : 'entry', signature: 'not_checked', fieldsBound: false };
    if (view.row !== null) {
      const leafJudged = judgeLeafEnvelope(view, undefined, ctx, { signedBefore: false });
      leafReport.signature = leafJudged.signature;
      anchored += leafJudged.anchored;
      uncomputable += leafJudged.uncomputable;
      if (leafJudged.finding !== undefined) findings.push(leafJudged.finding);
      else leafReport.fieldsBound = true;
    }
    walkFrom = view.hash;
    if (view.orgId !== null && view.orgId !== cp['orgId']) {
      proofFail(`the leaf is in org ${view.orgId}'s log and the checkpoint is ${String(cp['orgId'])}'s.`);
    } else if (view.index !== index) {
      proofFail(`the proof is for leaf ${String(p['leafIndex'])} and the leaf given is leaf ${String(view.index)}.`);
    } else if (view.hash !== p['leafHash']) {
      proofFail(`the proof's leafHash ${JSON.stringify(p['leafHash'])} is not the leaf's ${JSON.stringify(view.hash)}.`);
    }
  }
  let inclusion: VerifyOrgReadProofResult['inclusion'] = 'failed';
  if (p['treeSize'] !== cp['treeSize'] || p['rootHash'] !== cp['rootHash']) {
    proofFail(`the proof is for a tree of ${String(p['treeSize'])} leaves with root ${JSON.stringify(p['rootHash'])}, and the checkpoint signs ${String(cp['treeSize'])} leaves with root ${JSON.stringify(cp['rootHash'])}.`);
  } else if (index === null || !Number.isSafeInteger(p['treeSize']) || !Array.isArray(p['path']) || !(p['path'] as unknown[]).every((h) => typeof h === 'string')) {
    proofFail('leafIndex, treeSize or path is not in the shape the Server serves.');
  } else if (typeof walkFrom !== 'string' || !verifyOrgReadInclusion(walkFrom, index, p['treeSize'] as number, p['path'] as string[], cp['rootHash'] as string)) {
    proofFail(`the audit path does not walk leaf hash ${JSON.stringify(walkFrom)} at index ${index} to the signed root ${String(cp['rootHash'])} of the ${String(cp['treeSize'])}-leaf tree.`);
  } else {
    inclusion = 'included';
  }
  findings.push(...keyFindings(ctx));
  if (judged.cosignFinding !== undefined) findings.push(judged.cosignFinding);
  const valid = findings.length === 0;
  const keyTrust = settleKeyTrust(ctx.walkReport, anchored);
  const settled = conclude({ valid, findings, uncomputable, keyTrust }, ctx, options, (o) => verifyOrgReadProof(proof, checkpoint, leaf, o));
  return { valid, ...settled, findings, keyTrust, checkpoint: judged.report, leaf: leafReport, inclusion };
}

/** The rows a list of documents carries: pages read as their `data`, arrays flattened. */
function rowsOf(input: unknown, what: string, fn: string): unknown[] {
  const one = (v: unknown): unknown[] => (isRecord(v) && Array.isArray(v['data']) && !isCheckpoint(v) ? v['data'] as unknown[] : [v]);
  if (Array.isArray(input)) return input.flatMap(one);
  if (isRecord(input)) return one(input);
  throw new TypeError(`${fn}: ${what} must be a page, an array of pages, or an array of rows.`);
}

/**
 * Verify a walk over the read log offline: the leaves given (rows of
 * `GET /v1/audit/org-reads`, or a dump's `org_admin_reads` rows) and the tree
 * heads given (pages or rows of `GET /v1/audit/org-reads/checkpoints`), all
 * of one org.
 *
 * Every tree head is verified as `verifyOrgReadCheckpoint` verifies it, and
 * two at one tree size with different roots fail TENANT_CHECKPOINT_FORK. The
 * leaves must be contiguous (TENANT_READ_LEAF_INDEX_GAP); two different rows
 * at one index fail EXPORT_PAGE_CONFLICT. When the leaves start at index 0,
 * the root over leaves [0, treeSize) is recomputed for every tree head whose
 * size they reach and held to its signed root (TENANT_CHECKPOINT_ROOT_MISMATCH):
 * that establishes the leaf hashes a tree head signs, in order. A tree head
 * above the last leaf given, and every tree head when the leaves do not start
 * at 0, is verified on its own and reported `not_comparable`. A leaf that
 * carries its envelope is held to it as a dump's is, linked to the leaf
 * before it; a listing row's other columns are bound to nothing signed.
 */
export function verifyOrgReadLog(
  entries: OrgReadEntriesPage | ReadonlyArray<OrgReadEntriesPage | OrgReadEntryInput | OrgReadDumpRow> | null | undefined,
  checkpoints: OrgReadCheckpointsPage | ReadonlyArray<OrgReadCheckpointsPage | OrgReadCheckpointInput> | null | undefined,
  options: VerifyOrgReadOptions = {},
): VerifyOrgReadLogResult {
  const fn = 'verifyOrgReadLog';
  const ctx = contextOf(fn, options);
  const leafRows = entries === undefined || entries === null ? [] : rowsOf(entries, 'entries', fn);
  const cpRows = checkpoints === undefined || checkpoints === null ? [] : rowsOf(checkpoints, 'checkpoints', fn);
  const leaves = leafRows.map((r, i) => leafView(r, `entries[${i}]`));
  cpRows.forEach((r, i) => asCheckpoint(fn, r, `checkpoints[${i}]`));
  const orgs = new Set([...leaves.map((l) => l.orgId), ...cpRows.map((r) => (r as Record<string, unknown>)['orgId'])].filter((o): o is string => typeof o === 'string'));
  if (orgs.size > 1) throw new TypeError(`${fn}: the leaves and checkpoints given are of ${orgs.size} orgs (${[...orgs].join(', ')}); a walk reads one org's log.`);
  const orgId = orgs.size === 1 ? [...orgs][0] ?? null : null;
  const findings: OrgReadFinding[] = [];
  let anchored = 0;
  let uncomputable = 0;

  // The leaves, by index, once each.
  const byIndex = new Map<number, LeafView>();
  for (const leaf of leaves) {
    if (leaf.index === null || leaf.index < 0) {
      findings.push({ code: 'TENANT_READ_LEAF_INDEX_GAP', detail: `${leaf.source}: leafIndex is not a non-negative integer.` });
      continue;
    }
    const prior = byIndex.get(leaf.index);
    if (prior === undefined) {
      byIndex.set(leaf.index, leaf);
    } else if (prior.hash !== leaf.hash || (prior.row !== null && leaf.row !== null && prior.row['cose_sign1'] !== leaf.row['cose_sign1'])) {
      findings.push({ code: 'EXPORT_PAGE_CONFLICT', detail: `${prior.source} and ${leaf.source} are two different leaves at index ${leaf.index}: one of the pages was edited after the Server served it.`, leafIndex: leaf.index });
    } else if (prior.row === null && leaf.row !== null) {
      byIndex.set(leaf.index, leaf);
    }
  }
  const ordered = [...byIndex.values()].sort((a, b) => (a.index as number) - (b.index as number));
  const firstIndex = ordered[0]?.index ?? null;
  const lastIndex = ordered.at(-1)?.index ?? null;
  // Contiguous from the first index given; the held run stops at the first gap.
  const run: LeafView[] = [];
  for (const leaf of ordered) {
    const expected = (firstIndex as number) + run.length;
    if (leaf.index !== expected) {
      findings.push({ code: 'TENANT_READ_LEAF_INDEX_GAP', detail: `The leaves given skip from index ${expected - 1} to ${String(leaf.index)}: leaf ${expected} is missing from the log, or a page of the listing was left out.`, leafIndex: expected });
      break;
    }
    run.push(leaf);
  }
  const mustSign = { signedBefore: false };
  let withEnvelope = 0;
  let signedLeaves = 0;
  let leafFailed = false;
  for (const [k, leaf] of run.entries()) {
    if (leaf.hash === null || !HEX64.test(leaf.hash)) {
      findings.push({ code: 'TENANT_READ_LEAF_HASH_MISMATCH', detail: `${leaf.source} (leaf ${String(leaf.index)}): leafHash ${JSON.stringify(leaf.hash)} is not 64 lowercase hex characters.`, leafIndex: leaf.index as number });
      leafFailed = true;
      break;
    }
    if (leaf.row === null) continue;
    withEnvelope++;
    const prior = k > 0 ? run[k - 1] : undefined;
    const previousHash = leaf.index === 0 ? null : prior !== undefined ? prior.hash : undefined;
    const judged = judgeLeafEnvelope(leaf, previousHash, ctx, mustSign);
    anchored += judged.anchored;
    uncomputable += judged.uncomputable;
    if (judged.signature === 'verified') signedLeaves++;
    if (judged.finding !== undefined) {
      findings.push(judged.finding);
      if (judged.finding.code !== UNSUPPORTED) {
        leafFailed = true;
        break;
      }
    }
  }
  const fromZero = firstIndex === 0;
  const heldHashes = fromZero && !leafFailed ? run.map((l) => l.hash as string) : null;

  // The tree heads. Two at one size with different roots are a fork, read
  // from the fields served before anything else, as the dump reads them.
  const rootsBySize = new Map<number, { root: unknown; source: string }>();
  cpRows.forEach((raw, i) => {
    const cp = raw as Record<string, unknown>;
    const size = cp['treeSize'];
    if (!Number.isSafeInteger(size)) return;
    const prior = rootsBySize.get(size as number);
    if (prior === undefined) rootsBySize.set(size as number, { root: cp['rootHash'], source: `checkpoints[${i}]` });
    else if (prior.root !== cp['rootHash']) {
      findings.push({ code: 'TENANT_CHECKPOINT_FORK', detail: `${prior.source} and checkpoints[${i}] both sign tree size ${String(size)} with different roots: a Server fork or a signing-key compromise.`, treeSize: size as number });
    }
  });
  const listed: OrgReadListedCheckpoint[] = [];
  let best: { treeSize: number; id: string | null } | null = null;
  for (const [i, raw] of cpRows.entries()) {
    const cp = raw as Record<string, unknown>;
    const source = `checkpoints[${i}]`;
    const size = Number.isSafeInteger(cp['treeSize']) && (cp['treeSize'] as number) >= 0 ? cp['treeSize'] as number : null;
    // The root over the leaves held, compared before the tree head's claim
    // and key are read, as the Server's scan and the dump order them.
    const comparable = heldHashes !== null && size !== null && size <= heldHashes.length;
    const recomputed = heldHashes !== null && size !== null && comparable ? orgReadMerkleRoot(heldHashes.slice(0, size)) : null;
    if (comparable && size !== null && recomputed !== cp['rootHash']) {
      const detail = `The root over leaves 0 to ${size - 1} given is ${String(recomputed)}, and the tree head serves ${JSON.stringify(cp['rootHash'] ?? null)}.`;
      findings.push({ code: 'TENANT_CHECKPOINT_ROOT_MISMATCH', detail: `${source}: ${detail} The leaves served are not the ones the tree head was taken over.`, treeSize: size });
      const judged = judgeCheckpoint(cp, ctx, `${source} (tree size ${String(cp['treeSize'])})`);
      listed.push({ ...judged.report, source, leaves: 'root_mismatch', detail });
      continue;
    }
    const judged = judgeCheckpoint(cp, ctx, `${source} (tree size ${String(cp['treeSize'])})`);
    anchored += judged.anchored;
    uncomputable += judged.uncomputable;
    if (judged.finding !== undefined) findings.push(judged.finding);
    if (judged.cosignFinding !== undefined) findings.push(judged.cosignFinding);
    let comparison: OrgReadListedCheckpoint['leaves'] = 'not_comparable';
    let detail: string;
    if (judged.finding !== undefined || size === null) {
      detail = judged.finding?.detail ?? 'not a tree head.';
    } else if (comparable) {
      comparison = 'root_recomputed';
      detail = `The root over leaves 0 to ${size - 1} given is the signed root.`;
      if (judged.report.state === 'verified' && (best === null || size > best.treeSize)) best = { treeSize: size, id: judged.report.id };
    } else if (heldHashes === null) {
      detail = fromZero
        ? 'Not compared: the leaves given failed before a root could be taken over them.'
        : leaves.length === 0
          ? 'Not compared: no leaves were given.'
          : `Not compared: the leaves given start at index ${String(firstIndex)}, and a root is taken over leaves from index 0.`;
    } else {
      detail = `Not compared: the tree head signs ${size} leaves and the leaves given hold ${heldHashes.length}.`;
    }
    listed.push({ ...judged.report, source, leaves: comparison, detail });
  }
  findings.push(...keyFindings(ctx));
  const valid = findings.length === 0;
  const keyTrust = settleKeyTrust(ctx.walkReport, anchored);
  const settled = conclude({ valid, findings, uncomputable, keyTrust }, ctx, options, (o) => verifyOrgReadLog(entries, checkpoints, o));
  const held = run.length;
  const heldTo: VerifyOrgReadLogResult['heldTo'] = best !== null
    ? {
        by: 'signed_checkpoint',
        treeSize: best.treeSize,
        checkpointId: best.id,
        detail: best.treeSize === held
          ? `Leaves 0 to ${held - 1} are the ones signed tree head ${String(best.id)} commits to.`
          : `Leaves 0 to ${best.treeSize - 1} are the ones signed tree head ${String(best.id)} commits to; leaves ${best.treeSize} to ${held - 1} are held by the listing alone.`,
      }
    : {
        by: 'listing',
        treeSize: 0,
        checkpointId: null,
        detail: held === 0 ? 'No leaves were given.' : 'No signed tree head was recomputed from the leaves given: they are held by the listing alone.',
      };
  return {
    valid,
    ...settled,
    findings,
    keyTrust,
    orgId,
    leaves: { held, firstIndex, lastIndex, fromZero, withEnvelope, signed: signedLeaves },
    checkpoints: listed,
    heldTo,
    fieldsBound: held > 0 && withEnvelope === held,
  };
}

