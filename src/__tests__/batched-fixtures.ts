import { createHash, randomUUID } from 'node:crypto';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { RecordAuditExportInput } from '../audit-export.js';
import { BATCH_HEAD_CTY, BATCH_LEAF_FORMAT } from '../batch.js';
import { load, published } from './export-fixtures.js';
import { T0, makeKey, ms, signStatement, statement, type Alg, type TestKey } from './key-statements-helpers.js';

/**
 * The batched signing cadence, built here from the Server's format rather
 * than with the code under test: an entry carries protected-header label
 * -65541 = 1 and an empty signature, and a batch head (a COSE_Sign1 with the
 * batch-head content type) signs an RFC 9162 root over 56-byte leaves.
 */

export const COSE_ALG: Record<Alg, number> = { Ed25519: -8, ES256: -7, ES384: -35, 'ML-DSA-65': -49, 'ML-DSA-87': -50 };
export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

/** RFC 9162 section 2.1.1 Merkle tree hash over leaf data. */
export function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** RFC 9162 section 2.1.3.1 inclusion path for leaf `m`, leaf to root. */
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

export interface HeadOpts {
  id?: string;
  cty?: string;
  payload?: Record<string, unknown>;
  createdAt?: string;
}

export function signHead(key: TestKey, leaves: readonly Uint8Array[], opts: HeadOpts = {}) {
  const id = opts.id ?? randomUUID();
  const payload = cborEncode(opts.payload ?? {
    typ: 'batch-head',
    iss: 'https://ledger.example',
    batch: id,
    treeSize: leaves.length,
    root: Uint8Array.from(merkleRoot(leaves)),
    leaf: BATCH_LEAF_FORMAT,
    iat: 1796285504,
  }, rfc8949EncodeOptions);
  return {
    id,
    signingKeyId: key.kid,
    coseSign1: signStatement(payload, key, { cty: opts.cty ?? BATCH_HEAD_CTY }).toString('base64'),
    createdAt: opts.createdAt ?? '2026-12-03T08:11:44.330Z',
  };
}

export interface Built {
  exp: RecordAuditExportInput;
  /** Every leaf of the head, in index order; the export's entries are at `offset` onward. */
  leaves: Uint8Array[];
  offset: number;
  entryKey: TestKey;
  headKey: TestKey;
}

/**
 * valid.json rewritten as a Server on the batched cadence writes it: every
 * entry under `entryKey` with the marker and an empty signature, one head by
 * `headKey` over two leaves of another chain and then this chain's entries.
 */
export function batched(entryKey: TestKey = makeKey('ML-DSA-87'), headKey: TestKey = entryKey, head: HeadOpts = {}): Built {
  const exp = load('valid.json');
  const recordId = exp.exportMetadata.recordId;
  let previous: Buffer | null = null;
  for (const e of exp.entries) {
    const [protected0, , payload] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
    const header = cborDecode(protected0, { useMaps: true }) as Map<number, unknown>;
    header.set(1, COSE_ALG[entryKey.alg]);
    header.set(4, Uint8Array.from(Buffer.from(entryKey.kid, 'hex')));
    header.set(-65541, 1);
    (header.get(-65537) as Map<number, unknown>).set(2, previous === null ? null : Uint8Array.from(previous));
    const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([cborEncode(header, rfc8949EncodeOptions), new Map(), payload, new Uint8Array(0)], rfc8949EncodeOptions))]);
    const hash = sha256(envelope);
    e.integrity = { ...e.integrity, coseSign1: envelope.toString('base64'), payloadHash: hash.toString('hex'), previousHash: previous === null ? null : previous.toString('hex'), signingKeyId: entryKey.kid };
    previous = hash;
  }
  const other = randomUUID();
  const offset = 2;
  const leaves = [
    leafBytes(other, 1, 'aa'.repeat(32)),
    leafBytes(other, 2, 'bb'.repeat(32)),
    ...exp.entries.map((e, i) => leafBytes(recordId, i + 1, e.integrity.payloadHash)),
  ];
  const signed = signHead(headKey, leaves, head);
  exp.entries.forEach((e, i) => {
    e.integrity.batch = { batchId: signed.id, leafIndex: offset + i, treeSize: leaves.length, auditPath: merklePath(leaves, offset + i).map((h) => h.toString('hex')) };
  });
  const m = exp.exportMetadata;
  delete m.checkpointEvidence;
  m.batchHeads = [signed];
  const keys = entryKey === headKey ? [entryKey] : [entryKey, headKey];
  m.signingPublicKeys = Object.fromEntries(keys.map((k) => [k.kid, k.publicKey]));
  m.signingKeyWindows = Object.fromEntries(keys.map((k) => [k.kid, { activatedAt: ms(T0), retiredAt: null }]));
  m.signingKeyStatements = Object.fromEntries(keys.map((k) => [k.kid, [published(statement('genesis', k, { signers: [k], activatedAt: T0 }), '2026-09-01T00:00:00.000100Z')]]));
  return { exp, leaves, offset, entryKey, headKey };
}

export const pins = (b: Built): string[] => [...new Set([b.entryKey, b.headKey])].map((k) => `sha256:${k.digest}`);
