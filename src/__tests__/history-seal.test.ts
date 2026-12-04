import { describe, it, expect } from 'vitest';
import { createHash, randomUUID } from 'node:crypto';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { HISTORY_SEAL_CTY } from '../history-seal.js';
import { load, published, resignedUnder } from './export-fixtures.js';
import { T0, encodePayload, makeKey, ms, nextId, signStatement, statement, type Stored, type TestKey } from './key-statements-helpers.js';

/**
 * The history seal, built here from the Server's format rather than with the
 * code under test: at the retirement of a classical key, an ML-DSA key signs
 * an RFC 9162 root over one 56-byte leaf per chain (its tip), and the closure
 * of the retired key names that seal back.
 */

const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}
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

const SUCCEEDED = '2026-12-04T00:00:00.000000Z';
const RETIRED = '2026-12-05T00:00:00.000000Z';
const LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';

interface SealOpts {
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
}

interface Built {
  exp: RecordAuditExportInput;
  /** The classical key every entry is signed under. */
  classical: TestKey;
  /** Its ML-DSA successor, which retires it and signs the seal. */
  pq: TestKey;
  sealId: string;
}

/** A closure of `subject` by `endorser`, with the `history` member the retirement of a classical key carries. */
function closureWithHistory(subject: TestKey, endorser: TestKey, history: unknown): Stored {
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
function sealed(opts: SealOpts = {}): Built {
  const classical = makeKey('Ed25519');
  const pq = makeKey('ML-DSA-65');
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

const verify = (b: Built, pin: TestKey = b.pq) => verifyAuditExport(b.exp, { trustAnchors: [`sha256:${pin.digest}`] });

describe('entries a classical key signed, held to the history seal', () => {
  it('a sealed chain verifies and reads trusted from the ML-DSA pin', () => {
    const b = sealed();
    const result = verify(b);
    expect(result.brokenAt).toBeUndefined();
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('trusted');
    expect(result.historySeal).toEqual({ sealed: 3, unsealed: 0, unsealedKeys: [] });
    expect(result.optionalChecks.history_seal).toBe('applied');
    expect(result.keyTrust.findings).toEqual([]);
  });

  it('a walk pinned to the classical key reaches no ML-DSA key, so it is held to no seal', () => {
    const result = verify(sealed(), sealed().classical);
    // Another build's key: nothing in this export is anchored by it.
    expect(result.verdict).not.toBe('trusted');
    const b = sealed();
    const own = verify(b, b.classical);
    expect(own.optionalChecks.history_seal).toBe('skipped_no_input');
    expect(own.historySeal.sealed).toBe(0);
  });

  it('a pin on the classical key from before the move to ML-DSA reads unanchored, not failed, and names the key to pin', () => {
    const b = sealed();
    const both = verifyAuditExport(b.exp, { trustAnchors: [`sha256:${b.classical.digest}`, `sha256:${b.pq.digest}`] });
    expect(both.brokenAt).toBeUndefined();
    expect(both.verdict).toBe('trusted');
    const stale = verify(b, b.classical);
    expect(stale.keyTrust.successorPins).toEqual([`sha256:${b.pq.digest}`]);
    expect(stale.valid).toBe(false);
    expect(stale.verdict).toBe('unanchored');
  });

  it('a stale pin does not excuse anything else: an altered entry under it is still failed', () => {
    const b = sealed();
    const entry = b.exp.entries[1]!;
    entry.integrity.payloadHash = 'cc'.repeat(32);
    const result = verify(b, b.classical);
    expect(result.keyTrust.successorPins).toHaveLength(1);
    expect(result.verdict).toBe('failed');
  });

  it('with no trustAnchors nothing is held to a seal', () => {
    const b = sealed({ sealedAt: 2 });
    const result = verifyAuditExport(b.exp);
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('unanchored');
    expect(result.optionalChecks.history_seal).toBe('skipped_no_input');
  });

  it('an entry above the sealed position fails HISTORY_SEAL_EXCEEDED, and the ones at or below it hold', () => {
    const result = verify(sealed({ sealedAt: 2 }));
    expect(result.valid).toBe(false);
    expect(result.verdict).toBe('failed');
    expect(result.brokenAt).toMatchObject({ position: 3, code: 'HISTORY_SEAL_EXCEEDED' });
    expect(result.historySeal.sealed).toBe(2);
  });

  it('a chain the seal has no leaf for fails HISTORY_SEAL_MISSING_CHAIN', () => {
    const result = verify(sealed({ omitChain: true }));
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'HISTORY_SEAL_MISSING_CHAIN' });
  });

  it('entries rewritten under the classical key fail: the sealed tip is not the entry the export carries', () => {
    // What the holder of a broken classical key can do: re-sign the whole chain. The seal names the original tip.
    const b = sealed();
    const forged = resignedUnder(b.classical, (_i, stmt) => { stmt['forged'] = true; });
    b.exp.entries = forged.entries;
    const result = verify(b);
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'HISTORY_SEAL_INVALID' });
    expect(result.brokenAt!.detail).toContain('the entry at that position hashes to');
  });

  it('a leaf that names another entry hash does not reach the signed root', () => {
    const b = sealed();
    b.exp.exportMetadata.historySeals![0]!.proof!.leaf.entryHash = 'cc'.repeat(32);
    expect(verify(b).brokenAt).toMatchObject({ code: 'HISTORY_SEAL_INVALID' });
  });

  it('a seal past the end of the export has no entry to compare', () => {
    const b = sealed();
    b.exp.entries.pop();
    b.exp.exportMetadata.totalEntries = 2;
    const result = verify(b);
    expect(result.entries.some((e) => e.code === 'HISTORY_SEAL_INVALID')).toBe(true);
  });

  it.each([
    ['a proof for another chain', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.proof!.leaf.chainKey = 'ffffffff-ffff-4fff-8fff-ffffffffffff'; }],
    ['a leaf index past the tree', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.proof!.leafIndex = 3; }],
    ['a wrong sibling hash', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.proof!.auditPath[0] = 'dd'.repeat(32); }],
    ['a rootHash beside the seal that is not the signed root', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.rootHash = 'ee'.repeat(32); }],
    ['a treeSize beside the seal that is not the signed one', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.treeSize = 4; }],
    ['a seal filed for another key', (b: Built) => { b.exp.exportMetadata.historySeals![0]!.retiredKeyId = b.pq.kid; }],
    ['a signature with one bit flipped', (b: Built) => {
      const raw = Buffer.from(b.exp.exportMetadata.historySeals![0]!.coseSign1, 'base64');
      raw[raw.length - 1] ^= 1;
      b.exp.exportMetadata.historySeals![0]!.coseSign1 = raw.toString('base64');
    }],
  ])('%s is HISTORY_SEAL_INVALID', (_name, tamper) => {
    const b = sealed();
    tamper(b);
    const result = verify(b);
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'HISTORY_SEAL_INVALID' });
  });

  it.each([
    ['another content type', { cty: 'application/vnd.agledger.batch-head+cbor' }],
    ['another leaf format', { editSeal: (p: Record<string, unknown>) => { p['leaf'] = 'sha256'; } }],
    ['another seal id', { editSeal: (p: Record<string, unknown>) => { p['seal'] = randomUUID(); } }],
    ['no closure', { editSeal: (p: Record<string, unknown>) => { delete p['closure']; } }],
    ['a closure digest no counted closure has', { editSeal: (p: Record<string, unknown>) => { p['closure'] = 'ab'.repeat(32); } }],
    ['an extra member', { editSeal: (p: Record<string, unknown>) => { p['extra'] = 1; } }],
    ['a closure with no history member', { history: null }],
    ['a closure that names another seal', { history: (h: { root: Uint8Array; treeSize: number }) => ({ ...h, seal: randomUUID() }) }],
    ['a closure that names another root', { history: (h: { seal: string; treeSize: number }) => ({ ...h, root: new Uint8Array(32) }) }],
    ['a closure that names another tree size', { history: (h: { seal: string; root: Uint8Array }) => ({ ...h, treeSize: 9 }) }],
  ] as Array<[string, SealOpts]>)('a seal signed with %s is HISTORY_SEAL_INVALID', (_name, opts) => {
    const result = verify(sealed(opts));
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toMatchObject({ position: 1, code: 'HISTORY_SEAL_INVALID' });
  });

  it('malformed input is a failure code, never an exception', () => {
    const numberSeal = sealed();
    (numberSeal.exp.exportMetadata.historySeals![0] as unknown as Record<string, unknown>)['coseSign1'] = 7;
    expect(verify(numberSeal).brokenAt).toMatchObject({ code: 'HISTORY_SEAL_INVALID' });
    const numberId = sealed();
    (numberId.exp.exportMetadata as unknown as Record<string, unknown>)['recordId'] = 7;
    expect(() => verify(numberId)).not.toThrow();
    expect(verify(numberId).valid).toBe(false);
  });

  it('a seal the classical key signed over itself seals nothing', () => {
    const classicalSigner = makeKey('ES384');
    const b = sealed({ sealSigner: classicalSigner });
    b.exp.exportMetadata.signingPublicKeys![classicalSigner.kid] = classicalSigner.publicKey;
    expect(verify(b).brokenAt).toMatchObject({ code: 'HISTORY_SEAL_INVALID' });
  });
});

describe('a classical key no seal covers', () => {
  /** The transition: the ML-DSA key has succeeded, and the classical key is not retired yet. */
  function unretired(): Built {
    const b = sealed();
    const m = b.exp.exportMetadata;
    m.historySeals = [];
    m.signingKeyStatements![b.classical.kid] = [m.signingKeyStatements![b.classical.kid]![0]!];
    m.signingKeyWindows![b.classical.kid] = { activatedAt: ms(T0), retiredAt: null };
    return b;
  }

  it('reads unsealed: valid, never trusted, and says what seals it', () => {
    const result = verify(unretired());
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('unanchored');
    expect(result.historySeal.sealed).toBe(0);
    expect(result.historySeal.unsealed).toBe(3);
    expect(result.historySeal.unsealedKeys).toHaveLength(1);
    expect(result.historySeal.unsealedKeys[0]!.detail).toContain('Retire it on the Server and take the export again');
    expect(result.entries.every((e) => e.valid)).toBe(true);
  });

  it('a closure stripped from the export reads the same as a key not yet retired', () => {
    // Key statements are the holder's word: leaving the closure and the seal out must not read trusted.
    const b = sealed();
    const m = b.exp.exportMetadata;
    m.historySeals = [];
    m.signingKeyStatements![b.classical.kid] = [m.signingKeyStatements![b.classical.kid]![0]!];
    m.signingKeyWindows![b.classical.kid] = { activatedAt: ms(T0), retiredAt: null };
    expect(verify(b).verdict).toBe('unanchored');
  });

  it('a seal stripped while its closure stays is unsealed, not trusted', () => {
    const b = sealed();
    b.exp.exportMetadata.historySeals = [];
    const result = verify(b);
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('unanchored');
    expect(result.historySeal.unsealedKeys[0]!.detail).toContain('no history seal written at or after');
  });
});

describe('a classical key retired before any seal is held to the next seal', () => {
  /** Entries under `old`, which the sealed classical key succeeded and retired before the ML-DSA key existed. */
  function withOlderKey(opts: SealOpts = {}): Built {
    const old = makeKey('Ed25519');
    const b = sealed({ ...opts, entriesUnder: old });
    const m = b.exp.exportMetadata;
    m.signingPublicKeys![old.kid] = old.publicKey;
    m.signingKeyWindows![old.kid] = { activatedAt: ms(T0), retiredAt: '2026-12-03T12:00:00.000Z' };
    const succ = statement('succession', b.classical, { endorser: old, signers: [old, b.classical], activatedAt: '2026-12-03T10:00:00.000000Z' });
    const closeOld = statement('closure', old, { endorser: b.classical, signers: [b.classical], activatedAt: T0, retiredAt: '2026-12-03T12:00:00.000000Z' });
    m.signingKeyStatements![old.kid] = [
      published(statement('genesis', old, { signers: [old], activatedAt: T0 }), '2026-09-01T00:00:00.000050Z'),
      published(closeOld, '2026-12-03T12:00:00.000100Z'),
    ];
    // The sealed classical key is admitted by the older one, not by a genesis.
    m.signingKeyStatements![b.classical.kid] = [published(succ, '2026-12-03T10:00:00.000100Z'), m.signingKeyStatements![b.classical.kid]![1]!];
    m.signingKeyWindows![b.classical.kid] = { activatedAt: '2026-12-03T10:00:00.000Z', retiredAt: ms(RETIRED) };
    return b;
  }

  it('entries under an older classical key are sealed by the seal of the key that followed it', () => {
    const result = verify(withOlderKey());
    expect(result.brokenAt).toBeUndefined();
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('trusted');
    expect(result.historySeal).toEqual({ sealed: 3, unsealed: 0, unsealedKeys: [] });
  });

  it('and fail past the position that seal names', () => {
    const b = withOlderKey({ sealedAt: 1 });
    const result = verify(b);
    expect(result.brokenAt).toMatchObject({ position: 2, code: 'HISTORY_SEAL_EXCEEDED' });
    expect(result.brokenAt!.detail).toContain(b.sealId);
  });
});

describe('a Server that signs with ES384 throughout writes no seal and is held to none', () => {
  it('reads trusted with no seal', () => {
    const k = makeKey('Ed25519');
    const exp = resignedUnder(k);
    const m = exp.exportMetadata;
    delete m.checkpointEvidence;
    m.signingPublicKeys = { [k.kid]: k.publicKey };
    m.signingKeyWindows = { [k.kid]: { activatedAt: ms(T0), retiredAt: null } };
    m.signingKeyStatements = { [k.kid]: [published(statement('genesis', k, { signers: [k], activatedAt: T0 }), '2026-09-01T00:00:00.000100Z')] };
    const result = verifyAuditExport(exp, { trustAnchors: [`sha256:${k.digest}`] });
    expect(result.valid).toBe(true);
    expect(result.verdict).toBe('trusted');
    expect(result.optionalChecks.history_seal).toBe('skipped_no_input');
    expect(load('valid.json').entries).toHaveLength(3);
  });
});
