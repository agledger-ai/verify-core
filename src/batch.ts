/**
 * The batched signing cadence: an entry that carries no signature of its own
 * and is attested by a signed batch head.
 *
 * A Server on the batched cadence writes a record-chain or schema-chain entry
 * hash-chained as always, with the batch marker in its protected header
 * (label {@link BATCH_MARKER_LABEL}, value 1) and an empty signature. The
 * marker is inside the protected header, so the entry's `payloadHash` covers
 * it. A batch head then signs an RFC 9162 Merkle root over the leaves of the
 * entries it covers. An entry is verified by its leaf, an inclusion proof from
 * that leaf to the head's root, and the head's signature
 * (see `judgeBatchHead`). The platform-ops chain is never batched.
 *
 * A leaf is 56 bytes ({@link BATCH_LEAF_FORMAT}): the chain key's 16 uuid
 * bytes, the entry's chain position as a big-endian u64, and the entry's
 * `payloadHash` as 32 bytes. The chain key of a record chain is the record id.
 */
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { decode as cborDecode } from 'cborg';
import { rfc9162LeafHash, verifyRfc9162Inclusion } from './primitives.js';
import type { KeySource } from './chain.js';

/** Protected-header label of the batch marker. Its value is 1. */
export const BATCH_MARKER_LABEL = -65541;
/** Content type of a batch head's COSE_Sign1 (protected header label 3). */
export const BATCH_HEAD_CTY = 'application/vnd.agledger.batch-head+cbor';
/** The leaf format a batch head names in its signed payload. */
export const BATCH_LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';
/**
 * How long the Server lets a batched entry wait for its head before its scan
 * reports it. An entry no head covers yet is pending inside this, and
 * BATCH_UNATTESTED past it.
 */
export const BATCH_PENDING_GRACE_SECONDS = 300;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;

/** Whether a protected header carries the batch marker; false on any structural failure. */
export function isBatchedProtectedHeader(protectedBstr: Uint8Array): boolean {
  try {
    const header = cborDecode(protectedBstr, { ...STRICT_CBOR_DECODE, useMaps: true }) as unknown;
    if (!(header instanceof Map)) return false;
    const marker: unknown = header.get(BATCH_MARKER_LABEL);
    return marker === 1 || marker === 1n;
  } catch {
    return false;
  }
}

/**
 * The 56 leaf bytes for one entry, or null when the chain key is not a uuid,
 * the position is not a positive safe integer, or the hash is not 64 lowercase
 * hex characters.
 */
export function batchLeafBytes(chainKey: string, chainPosition: number, entryHash: string): Uint8Array | null {
  if (typeof chainKey !== 'string' || !UUID.test(chainKey)) return null;
  if (!Number.isSafeInteger(chainPosition) || chainPosition < 1) return null;
  if (typeof entryHash !== 'string' || !HEX64.test(entryHash)) return null;
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(chainPosition), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return new Uint8Array(out);
}

/**
 * The inclusion proof an artifact carries for one batched entry: an export's
 * `entries[].integrity.batch`, or a dump's `vault_batch_leaves.ndjson` row.
 */
export interface BatchProofInput {
  /** The head that covers the entry. */
  batchId: string;
  leafIndex: number;
  treeSize: number;
  /** Lowercase hex node hashes, leaf to root. */
  auditPath: readonly string[];
  /**
   * The entry hash the artifact's leaf row names (a dump's `entry_hash`). An
   * export carries none: the leaf is derived from the entry itself.
   */
  entryHash?: string;
}

/**
 * What the verifier concluded about one batch head (see `judgeBatchHead`).
 *
 * - `ok`: the head's signature verifies under a key the walk accepts, inside
 *   that key's window at the head's write time, and its signed payload is a
 *   head for the id it is filed under.
 * - `accounted`: it verifies in every respect under a key `distrustedKeys`
 *   names, written in the span that entry and the trusted retirement of the
 *   key account for. It attests nothing; the entries it covers are listed.
 * - `unsupported`: its key commits to an algorithm this host cannot compute.
 *   Not verified, and not tamper evidence.
 * - `invalid`: anything else.
 */
export interface BatchHeadVerdict {
  id: string;
  state: 'ok' | 'accounted' | 'unsupported' | 'invalid';
  detail: string;
  /** The signed tree size and root (lowercase hex); null when the payload did not decode. */
  treeSize: number | null;
  root: string | null;
  signingKeyId: string | null;
  keySource?: KeySource;
}

/** Batch heads by id, as `verifyChain` reads them. */
export type BatchHeadRegistry = ReadonlyMap<string, BatchHeadVerdict>;

/**
 * Check one entry's inclusion proof against a head whose verdict is `ok` or
 * `accounted`. Returns null when the proof reaches the signed root from the
 * entry's own leaf, else what is wrong with it.
 */
export function checkBatchProof(
  chainKey: string,
  chainPosition: number,
  payloadHash: string,
  proof: BatchProofInput,
  head: BatchHeadVerdict,
): string | null {
  if (head.treeSize === null || head.root === null) return `Batch head ${head.id} carries no signed tree size or root.`;
  if (proof.entryHash !== undefined && proof.entryHash !== payloadHash) {
    return `The batch leaf for this entry names entry hash ${String(proof.entryHash).slice(0, 16)}..., and the entry's payloadHash is ${payloadHash.slice(0, 16)}...`;
  }
  const leaf = batchLeafBytes(chainKey, chainPosition, payloadHash);
  if (leaf === null) return `No batch leaf can be built for chain key ${JSON.stringify(chainKey)} at position ${chainPosition}.`;
  if (!Number.isSafeInteger(proof.leafIndex) || !Number.isSafeInteger(proof.treeSize) || proof.leafIndex < 0) {
    return 'The batch proof carries a leafIndex or treeSize that is not a non-negative integer.';
  }
  if (proof.treeSize !== head.treeSize) {
    return `The batch proof is for a tree of ${proof.treeSize} leaves, and head ${head.id} signs ${head.treeSize}.`;
  }
  if (proof.leafIndex >= head.treeSize) {
    return `The batch proof names leaf ${proof.leafIndex}, past the ${head.treeSize} leaves head ${head.id} signs.`;
  }
  const hashes: unknown = proof.auditPath;
  if (!Array.isArray(hashes) || !hashes.every((h): h is string => typeof h === 'string' && HEX64.test(h))) {
    return 'The batch proof\'s auditPath is not an array of 64-character lowercase hex hashes.';
  }
  const path = hashes.map((h) => new Uint8Array(Buffer.from(h, 'hex')));
  const root = new Uint8Array(Buffer.from(head.root, 'hex'));
  if (!verifyRfc9162Inclusion(rfc9162LeafHash(leaf), proof.leafIndex, proof.treeSize, path, root)) {
    return `The batch proof does not reach the root head ${head.id} signs from this entry's leaf (chain key, position ${chainPosition}, payloadHash).`;
  }
  return null;
}
