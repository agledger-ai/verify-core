import { describe, it, expect } from 'vitest';
import { createHash, randomUUID } from 'node:crypto';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { judgeBatchHead } from '../batch-head.js';
import { BATCH_HEAD_CTY, BATCH_LEAF_FORMAT, batchLeafBytes, isBatchedProtectedHeader } from '../batch.js';
import { buildKeyRegistry } from '../chain.js';
import { load, published } from './export-fixtures.js';
import { T0, makeKey, ms, signStatement, statement, type Alg, type TestKey } from './key-statements-helpers.js';

/**
 * The batched signing cadence, built here from the Server's format rather
 * than with the code under test: an entry carries protected-header label
 * -65541 = 1 and an empty signature, and a batch head (a COSE_Sign1 with the
 * batch-head content type) signs an RFC 9162 root over 56-byte leaves.
 */

const COSE_ALG: Record<Alg, number> = { Ed25519: -8, ES256: -7, ES384: -35, 'ML-DSA-65': -49, 'ML-DSA-87': -50 };
const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

/** RFC 9162 section 2.1.1 Merkle tree hash over leaf data. */
function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** RFC 9162 section 2.1.3.1 inclusion path for leaf `m`, leaf to root. */
function merklePath(leaves: readonly Uint8Array[], m: number): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return m < k
    ? [...merklePath(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))]
    : [...merklePath(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))];
}

function leafBytes(chainKey: string, position: number, entryHash: string): Uint8Array {
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(position), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return out;
}

interface HeadOpts {
  id?: string;
  cty?: string;
  payload?: Record<string, unknown>;
  createdAt?: string;
}

function signHead(key: TestKey, leaves: readonly Uint8Array[], opts: HeadOpts = {}) {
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

interface Built {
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
function batched(entryKey: TestKey = makeKey('ML-DSA-87'), headKey: TestKey = entryKey, head: HeadOpts = {}): Built {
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

const pins = (b: Built): string[] => [...new Set([b.entryKey, b.headKey])].map((k) => `sha256:${k.digest}`);

describe('a batched export verifies through its proofs and head', () => {
  it.each(['ML-DSA-87', 'ML-DSA-65', 'ES384'] as const)('under %s: every entry is signed through the head, and the pinned verdict is trusted', (alg) => {
    const b = batched(makeKey(alg));
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.brokenAt).toBeUndefined();
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('trusted');
    expect(result.signatureCoverage).toEqual({ signed: 3, unsigned: 0, skipped: 0, total: 3, pending: 0, batched: 3 });
    expect(result.entries.map((e) => e.signature)).toEqual(['ok', 'ok', 'ok']);
  });

  it('takes a head signed by another key than the entries name', () => {
    const b = batched(makeKey('ES384'), makeKey('ML-DSA-87'));
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.valid).toBe(true);
    expect(result.signatureCoverage.batched).toBe(3);
  });

  it('the marker is read from the protected header only', () => {
    const b = batched();
    const parts = cborDecode(Buffer.from(b.exp.entries[0]!.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array];
    expect(isBatchedProtectedHeader(parts[0])).toBe(true);
    const plain = cborDecode(Buffer.from(load('valid.json').entries[0]!.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array];
    expect(isBatchedProtectedHeader(plain[0])).toBe(false);
    expect(isBatchedProtectedHeader(Uint8Array.of(0xff))).toBe(false);
  });

  it('builds the 56-byte leaf the Server signs over', () => {
    const b = batched();
    const e = b.exp.entries[1]!;
    expect(Buffer.from(batchLeafBytes(b.exp.exportMetadata.recordId, 2, e.integrity.payloadHash)!).equals(Buffer.from(b.leaves[b.offset + 1]!))).toBe(true);
    expect(batchLeafBytes('not-a-uuid', 1, e.integrity.payloadHash)).toBeNull();
    expect(batchLeafBytes(b.exp.exportMetadata.recordId, 0, e.integrity.payloadHash)).toBeNull();
    expect(batchLeafBytes(b.exp.exportMetadata.recordId, 1, 'AB'.repeat(32))).toBeNull();
  });
});

describe('an entry no head covers', () => {
  it('is pending when it was written within the grace of the export being cut, and counts as unsigned', () => {
    const b = batched();
    delete b.exp.entries[2]!.integrity.batch;
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.valid).toBe(true);
    expect(result.entries[2]).toMatchObject({ valid: true, signature: 'pending' });
    expect(result.signatureCoverage).toMatchObject({ signed: 2, batched: 2, pending: 1 });
    // Nothing verified it, so it is not among the verified entries.
    expect(result).toMatchObject({ totalEntries: 3, verifiedEntries: 2 });
  });

  it('an export dated at the start of year 0000 dates nothing: the entry fails, and the call returns', () => {
    const b = batched();
    delete b.exp.entries[2]!.integrity.batch;
    b.exp.exportMetadata.exportDate = '0000-01-01T00:00:00Z';
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 3, code: 'BATCH_UNATTESTED' });
  });

  it('fails BATCH_UNATTESTED once the export was cut longer after it than the grace', () => {
    const b = batched();
    delete b.exp.entries[2]!.integrity.batch;
    b.exp.exportMetadata.exportDate = '2026-12-03T08:16:44.308Z';
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 3, code: 'BATCH_UNATTESTED' });
  });

  it('fails BATCH_UNATTESTED when the export does not say when it was cut', () => {
    const b = batched();
    delete b.exp.entries[0]!.integrity.batch;
    delete b.exp.exportMetadata.exportDate;
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 1, code: 'BATCH_UNATTESTED' });
  });

  it('a result whose every entry is pending is not a trusted verdict', () => {
    const b = batched();
    for (const e of b.exp.entries) delete e.integrity.batch;
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.valid).toBe(true);
    expect(result.signatureCoverage).toMatchObject({ signed: 0, pending: 3 });
    expect(result.verdict).toBe('unanchored');
  });
});

describe('a proof that does not reach the signed root', () => {
  const MISMATCH = { position: 2, code: 'BATCH_LEAF_MISMATCH' };
  const brokenAfter = (edit: (b: Built) => void) => {
    const b = batched();
    edit(b);
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    return result.valid ? undefined : result.brokenAt;
  };

  it('an audit path node changed', () => {
    expect(brokenAfter((b) => {
      const path = b.exp.entries[1]!.integrity.batch!.auditPath;
      path[0] = `${path[0]!.slice(0, 62)}${path[0]!.endsWith('00') ? '01' : '00'}`;
    })).toMatchObject(MISMATCH);
  });
  it('another entry\'s leaf index', () => {
    expect(brokenAfter((b) => { b.exp.entries[1]!.integrity.batch!.leafIndex = b.offset; })).toMatchObject(MISMATCH);
  });
  it('a tree size the head does not sign', () => {
    expect(brokenAfter((b) => { b.exp.entries[1]!.integrity.batch!.treeSize = 4; })).toMatchObject(MISMATCH);
  });
  it('a leaf index past the signed tree', () => {
    expect(brokenAfter((b) => { b.exp.entries[1]!.integrity.batch!.leafIndex = 5; })).toMatchObject(MISMATCH);
  });
  it('a path that is not hex hashes', () => {
    expect(brokenAfter((b) => { b.exp.entries[1]!.integrity.batch!.auditPath = ['zz']; })).toMatchObject(MISMATCH);
  });
  it('a proof that is not an object', () => {
    expect(brokenAfter((b) => { (b.exp.entries[1]!.integrity as { batch: unknown }).batch = 'head'; })).toMatchObject(MISMATCH);
  });

  it('an export filed under another record id: the leaf names the chain', () => {
    const b = batched();
    b.exp.exportMetadata.recordId = randomUUID();
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(result.valid).toBe(false);
    expect(result.entries[0]!.code).toBe('BATCH_LEAF_MISMATCH');
  });
});

describe('a head that does not hold', () => {
  const HEAD_INVALID = { position: 1, code: 'BATCH_HEAD_INVALID' };
  const broken = (b: Built) => {
    const result = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    return result.valid ? undefined : result.brokenAt;
  };

  it('is absent from the export', () => {
    const b = batched();
    b.exp.exportMetadata.batchHeads = [];
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/does not carry/) as unknown });
  });

  it('carries a signature that does not verify', () => {
    const b = batched();
    const head = b.exp.exportMetadata.batchHeads![0]!;
    const bytes = Buffer.from(head.coseSign1, 'base64');
    bytes[bytes.length - 1] = bytes.at(-1)! ^ 0xff;
    head.coseSign1 = bytes.toString('base64');
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/signature does not verify/) as unknown });
  });

  it('is signed as a key statement, not as a batch head', () => {
    const b = batched(undefined, undefined, { cty: 'application/vnd.agledger.key-statement+cbor' });
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/not signed as a batch head/) as unknown });
  });

  it('signs another id than it is filed under', () => {
    const b = batched();
    b.exp.exportMetadata.batchHeads![0]!.id = randomUUID();
    for (const e of b.exp.entries) e.integrity.batch!.batchId = b.exp.exportMetadata.batchHeads![0]!.id;
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/signs the id/) as unknown });
  });

  it('is filed under another key than the one it signs as', () => {
    const b = batched();
    b.exp.exportMetadata.batchHeads![0]!.signingKeyId = '00'.repeat(8);
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/signed kid/) as unknown });
  });

  it('was written before its key was activated', () => {
    const b = batched(undefined, undefined, { createdAt: '2026-08-01T00:00:00.000Z' });
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/activat/i) as unknown });
  });

  it('is signed by a key no statement links to the pin', () => {
    const b = batched(makeKey('ML-DSA-87'), makeKey('ML-DSA-87'));
    const result = verifyAuditExport(b.exp, { trustAnchors: [`sha256:${b.entryKey.digest}`] });
    expect(result.valid).toBe(false);
    expect(result.entries[0]).toMatchObject({ code: 'BATCH_HEAD_INVALID' });
    expect(result.entries[0]!.detail).toMatch(/not linked by any signed key statement/);
  });

  it('is listed twice with different bytes', () => {
    const b = batched();
    const head = b.exp.exportMetadata.batchHeads![0]!;
    // ML-DSA signing is randomized, so the second head's bytes differ.
    b.exp.exportMetadata.batchHeads!.push(signHead(b.headKey, b.leaves, { id: head.id }));
    expect(broken(b)).toMatchObject({ ...HEAD_INVALID, detail: expect.stringMatching(/listed twice/) as unknown });
  });
});

describe('judgeBatchHead on the payload', () => {
  const key = makeKey('ML-DSA-65');
  const keys = buildKeyRegistry([{ keyId: key.kid, spkiBase64: key.publicKey, source: 'supplied' }]);
  const leaves = [leafBytes(randomUUID(), 1, 'cc'.repeat(32))];
  const base = (id: string): Record<string, unknown> => ({
    typ: 'batch-head', iss: 'https://ledger.example', batch: id, treeSize: 1, root: Uint8Array.from(merkleRoot(leaves)), leaf: BATCH_LEAF_FORMAT, iat: 1,
  });

  it('accepts the seven-member payload and reports the signed size and root', () => {
    const head = signHead(key, leaves);
    expect(judgeBatchHead(head, keys)).toMatchObject({ state: 'ok', treeSize: 1, root: merkleRoot(leaves).toString('hex'), signingKeyId: key.kid, keySource: 'supplied' });
  });

  it.each([
    ['an eighth member', (p: Record<string, unknown>) => { p['extra'] = 1; }],
    ['a root that is not 32 bytes', (p: Record<string, unknown>) => { p['root'] = new Uint8Array(31); }],
    ['another typ', (p: Record<string, unknown>) => { p['typ'] = 'history-seal'; }],
    ['a tree size that is not an integer', (p: Record<string, unknown>) => { p['treeSize'] = 1.5; }],
    ['another leaf format', (p: Record<string, unknown>) => { p['leaf'] = 'sha256'; }],
  ])('refuses %s', (_name, edit) => {
    const id = randomUUID();
    const payload = base(id);
    edit(payload);
    expect(judgeBatchHead(signHead(key, leaves, { id, payload }), keys).state).toBe('invalid');
  });

  it('binds a dump row\'s tree_size and root_hash columns to what the head signs', () => {
    const head = signHead(key, leaves);
    const root = merkleRoot(leaves).toString('hex');
    expect(judgeBatchHead({ ...head, treeSize: 1, rootHash: root }, keys).state).toBe('ok');
    expect(judgeBatchHead({ ...head, treeSize: 2, rootHash: root }, keys).state).toBe('invalid');
    expect(judgeBatchHead({ ...head, treeSize: 1, rootHash: 'dd'.repeat(32) }, keys).state).toBe('invalid');
  });

  it('compares the registry\'s declared algorithm without case, as for an entry\'s key', () => {
    const lower = buildKeyRegistry([{ keyId: key.kid, spkiBase64: key.publicKey, source: 'supplied', algorithm: 'ml-dsa-65' }]);
    expect(judgeBatchHead(signHead(key, leaves), lower).state).toBe('ok');
    const lying = buildKeyRegistry([{ keyId: key.kid, spkiBase64: key.publicKey, source: 'supplied', algorithm: 'Ed25519' }]);
    expect(judgeBatchHead(signHead(key, leaves), lying).state).toBe('invalid');
  });

  it('never throws on a head that is not one', () => {
    expect(judgeBatchHead({} as never, keys).state).toBe('invalid');
    expect(judgeBatchHead({ id: 'x', signingKeyId: key.kid, coseSign1: 'not base64 cose' }, keys).state).toBe('invalid');
  });
});

describe('the marker and the signature agree', () => {
  /** Rewrite entry `i`'s envelope and relink everything after it. */
  function rewrite(b: Built, i: number, edit: (header: Map<number, unknown>) => Uint8Array): void {
    let previous: Buffer | null = null;
    b.exp.entries.forEach((e, at) => {
      const [protected0, , payload, sig0] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array, Uint8Array];
      const header = cborDecode(protected0, { useMaps: true }) as Map<number, unknown>;
      const signature = at === i ? edit(header) : sig0;
      (header.get(-65537) as Map<number, unknown>).set(2, previous === null ? null : Uint8Array.from(previous));
      const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([cborEncode(header, rfc8949EncodeOptions), new Map(), payload, signature], rfc8949EncodeOptions))]);
      const hash = sha256(envelope);
      e.integrity = { ...e.integrity, coseSign1: envelope.toString('base64'), payloadHash: hash.toString('hex'), previousHash: previous === null ? null : previous.toString('hex') };
      previous = hash;
    });
  }

  it('a marked entry with a signature is refused', () => {
    const b = batched();
    rewrite(b, 0, () => new Uint8Array(4627));
    const result = verifyAuditExport(b.exp);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'CHAIN_SIGNATURE_INVALID' });
    expect(result.brokenAt?.detail).toMatch(/batch marker/);
  });

  it('an unmarked entry with an empty signature is refused', () => {
    const b = batched();
    rewrite(b, 0, (header) => { header.delete(-65541); return new Uint8Array(0); });
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_SIGNATURE_INVALID' });
  });

  it('a marked entry under another algorithm\'s label is alg-mismatch', () => {
    const b = batched();
    rewrite(b, 0, (header) => { header.set(1, -8); return new Uint8Array(0); });
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_ALG_MISMATCH' });
  });

  it('a marked entry whose key is not in the export is CHAIN_SIGNATURE_MISSING_KEY, whatever its proof says', () => {
    const b = batched(makeKey('ES384'), makeKey('ML-DSA-87'));
    b.exp.exportMetadata.signingPublicKeys = { [b.headKey.kid]: b.headKey.publicKey };
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_SIGNATURE_MISSING_KEY' });
  });

  it('a marked entry written before its key was activated fails on the key window', () => {
    const b = batched();
    b.exp.exportMetadata.signingKeyWindows![b.entryKey.kid] = { activatedAt: '2026-12-04T00:00:00.000Z', retiredAt: null };
    b.exp.exportMetadata.signingKeyStatements = {};
    expect(verifyAuditExport(b.exp).brokenAt).toMatchObject({ position: 1, code: 'CHAIN_KEY_NOT_YET_ACTIVE' });
  });
});
