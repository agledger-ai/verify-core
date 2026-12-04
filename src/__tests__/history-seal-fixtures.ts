import { createHash, randomUUID } from 'node:crypto';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { RecordAuditExportInput } from '../audit-export.js';
import { HISTORY_SEAL_CTY } from '../history-seal.js';
import { published, resignedUnder } from './export-fixtures.js';
import { T0, encodePayload, makeKey, ms, nextId, signStatement, statement, type Stored, type TestKey } from './key-statements-helpers.js';

/**
 * The history seal, built here from the Server's format rather than with the
 * code under test: at the retirement of a classical key, an ML-DSA key signs
 * an RFC 9162 root over one 56-byte leaf per chain (its tip), and the closure
 * of the retired key names that seal back.
 */

export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
export function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}
export function merklePath(leaves: readonly Uint8Array[], m: number): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return m < k
    ? [...merklePath(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))]
    : [...merklePath(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))];
}
export function leafBytes(chainKey: string, position: number, entryHash: string): Uint8Array {
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(position), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return out;
}

export const SUCCEEDED = '2026-12-04T00:00:00.000000Z';
export const RETIRED = '2026-12-05T00:00:00.000000Z';
export const LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';

export interface SealOpts {
  /** The chain position the seal names for this record; default the tip. */
  sealedAt?: number;
  /** The entry hash the leaf names; default the entry's own. */
  leafHash?: string;
  /** Leave this record's chain out of the tree. */
  omitChain?: boolean;
  /** Edit the seal payload before it is signed. */
  editSeal?: (payload: Record<string, unknown>) => void;
  /** Sign the seal with this key instead of the ML-DSA successor. */
  sealSigner?: TestKey;
  /** Edit the closure's `history` member before it is signed; null drops it. */
  history?: ((h: { seal: string; root: Uint8Array; treeSize: number }) => unknown) | null;
  cty?: string;
  /** Sign the entries under this key instead of the sealed classical key. */
  entriesUnder?: TestKey;
  /** The successor's parameter set; default ML-DSA-65. */
  pqAlg?: 'ML-DSA-65' | 'ML-DSA-87';
}

export interface Built {
  exp: RecordAuditExportInput;
  /** The classical key every entry is signed under. */
  classical: TestKey;
  /** Its ML-DSA successor, which retires it and signs the seal. */
  pq: TestKey;
  sealId: string;
}

/** A closure of `subject` by `endorser`, with the `history` member the retirement of a classical key carries. */
export function closureWithHistory(subject: TestKey, endorser: TestKey, history: unknown): Stored {
  const base = statement('closure', subject, { endorser, signers: [endorser], activatedAt: T0, retiredAt: RETIRED });
  const bytes = history === undefined
    ? encodePayload(base.payload)
    : cborEncode({
      typ: 'closure',
      iss: base.payload.iss,
      subject: { ...base.payload.subject, spki: Uint8Array.from(Buffer.from(subject.publicKey, 'base64')) },
      endorser: base.payload.endorser,
      iat: base.payload.iat,
      forced: false,
      history,
    }, rfc8949EncodeOptions);
  return { ...base, id: nextId(), cose: [signStatement(bytes, endorser)], digest: sha256(bytes).toString('hex') };
}

/**
 * valid.json as a Server that moved from Ed25519 to ML-DSA holds it: every
 * entry under the Ed25519 key, the ML-DSA key succeeding it, then retiring it
 * with a closure and a history seal over three chains.
 */
export function sealed(opts: SealOpts = {}): Built {
  const classical = makeKey('Ed25519');
  const pq = makeKey(opts.pqAlg ?? 'ML-DSA-65');
  const exp = resignedUnder(opts.entriesUnder ?? classical);
  const m = exp.exportMetadata;
  delete m.checkpointEvidence;
  const recordId = m.recordId;
  const tip = opts.sealedAt ?? exp.entries.length;
  const own = leafBytes(recordId, tip, opts.leafHash ?? exp.entries[tip - 1]!.integrity.payloadHash);
  // Leaves in chain-key order; this record's chain sits between two others.
  const others = [leafBytes('00000000-0000-0000-0000-000000000000', 7, 'aa'.repeat(32)), leafBytes('ffffffff-ffff-4fff-8fff-ffffffffffff', 2, 'bb'.repeat(32))];
  const leaves = opts.omitChain === true ? others : [others[0]!, own, others[1]!];
  const root = Uint8Array.from(merkleRoot(leaves));
  const sealId = randomUUID();

  const historyMember = { seal: sealId, root, treeSize: leaves.length };
  const closure = closureWithHistory(classical, pq, opts.history === null ? undefined : opts.history ? opts.history(historyMember) : historyMember);
  const payload: Record<string, unknown> = {
    typ: 'history-seal',
    iss: 'https://ledger.example',
    seal: sealId,
    treeSize: leaves.length,
    root,
    leaf: LEAF_FORMAT,
    subject: { kid: classical.kid, spkiSha256: classical.digest, alg: classical.alg, activatedAt: T0, retiredAt: RETIRED },
    closure: closure.digest,
    iat: 1796428800,
  };
  opts.editSeal?.(payload);
  const signer = opts.sealSigner ?? pq;
  const coseSign1 = signStatement(cborEncode(payload, rfc8949EncodeOptions), signer, { cty: opts.cty ?? HISTORY_SEAL_CTY }).toString('base64');

  m.signingPublicKeys = { [classical.kid]: classical.publicKey, [pq.kid]: pq.publicKey };
  m.signingKeyWindows = { [classical.kid]: { activatedAt: ms(T0), retiredAt: ms(RETIRED) }, [pq.kid]: { activatedAt: ms(SUCCEEDED), retiredAt: null } };
  m.signingKeyStatements = {
    [classical.kid]: [
      published(statement('genesis', classical, { signers: [classical], activatedAt: T0 }), '2026-09-01T00:00:00.000100Z'),
      published(closure, '2026-12-05T00:00:00.000100Z'),
    ],
    [pq.kid]: [published(statement('succession', pq, { endorser: classical, signers: [classical, pq], activatedAt: SUCCEEDED }), '2026-12-04T00:00:00.000100Z')],
  };
  m.historySeals = [{
    id: sealId,
    retiredKeyId: classical.kid,
    signingKeyId: signer.kid,
    treeSize: leaves.length,
    rootHash: Buffer.from(root).toString('hex'),
    coseSign1,
    createdAt: '2026-12-05T00:00:00.000200Z',
    proof: opts.omitChain === true ? null : { leaf: { chainKey: recordId, chainPosition: tip, entryHash: opts.leafHash ?? exp.entries[tip - 1]!.integrity.payloadHash }, leafIndex: 1, auditPath: merklePath(leaves, 1).map((h) => h.toString('hex')) },
  }];
  return { exp, classical, pq, sealId };
}

