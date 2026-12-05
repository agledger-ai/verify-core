import { describe, expect, it, vi } from 'vitest';

/**
 * A host that refuses ES384 when computing under it, and an anchor document
 * of a chain the walk holds no entry of, signed by an ES384 key the walk
 * publishes. The anchor cannot be checked here, so the walk cannot place what
 * it shows: the verdict is held at best `unanchored`, never failed on it.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const refused = (input: unknown): boolean => {
    const k = input !== null && typeof input === 'object' && !(input instanceof actual.KeyObject) && 'key' in input ? (input as { key: unknown }).key : input;
    return k instanceof actual.KeyObject && k.asymmetricKeyType === 'ec' && k.asymmetricKeyDetails?.namedCurve === 'secp384r1';
  };
  return {
    ...actual,
    default: actual,
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      if (refused(key)) throw Object.assign(new Error('operation not supported for this keytype'), { code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE' });
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { verifyBulkExport } = await import('../bulk-export.js');
const { anchorDocument, exportUnder, JUDGED_THROUGH, objectKeyOf, checkpointEnvelope } = await import('./anchor-fixtures.js');
const { ed25519BulkPage, queryHashOf } = await import('./bulk-fixtures.js');
const { makeKey } = await import('./key-statements-helpers.js');

const key = makeKey();
const es = makeKey('ES384');
const base = exportUnder(key);
const OTHER = '7b0c1d9e-1111-4222-8333-944455556666';
const READ_AT = new Date((JUDGED_THROUGH + 1) * 1000).toISOString();

function page() {
  const rows = base.entries.map((e, i) => ({
    ...(structuredClone(e) as unknown as Record<string, unknown>),
    integrity: undefined,
    id: `01a24000-0000-7000-8000-${(10 + i).toString(16).padStart(12, '0')}`,
    payloadHash: e.integrity.payloadHash,
    previousHash: e.integrity.previousHash,
    coseSign1: e.integrity.coseSign1,
    signingKeyId: e.integrity.signingKeyId,
  }));
  return {
    ...ed25519BulkPage(),
    data: rows,
    exportMetadata: { exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE', signingPublicKey: key.publicKey, signingPublicKeys: { [key.kid]: key.publicKey, [es.kid]: es.publicKey } },
    bulkExport: { exportBatchId: 'x', manifestId: 'y', recordCount: 1, queryHash: queryHashOf({ agentId: null, cursor: null, from: null, limit: 100, recordId: null, to: null }) },
  } as never;
}

describe('an unheld chain\'s checkpoint this host cannot check', () => {
  it('holds the walk at best unanchored rather than failing it', () => {
    const spec = { chainKey: OTHER, position: 4, tip: 'ab'.repeat(32), iat: JUDGED_THROUGH - 100 };
    const pin = { trustAnchors: [`sha256:${key.digest}`, `sha256:${es.digest}`] };
    const cp = { id: 'c1', recordId: OTHER, chain: 'record', chainPosition: 4, payloadHash: spec.tip, coseSign1: checkpointEnvelope(es, spec), signingKeyId: es.kid, createdAt: READ_AT };
    const r = verifyBulkExport([page()], { ...pin, exportDate: READ_AT, checkpoints: [{ data: [cp] }], anchorDocuments: [{ source: 'a.json', document: anchorDocument(es, spec), objectKey: objectKeyOf(spec) }] });
    expect(r.findings).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.verdict).toBe('unanchored');
    expect(r.chainSet).toMatchObject({ state: 'undecided', missing: [] });
    expect(r.capped.map((c) => c.reason)).toContain('chain_set_undecided');
    expect(r.chainSet.undecided).toEqual([{ chainKey: OTHER, reason: 'a check of its checkpoint this host could not compute' }]);
  });
});

describe('a listed checkpoint of a held chain this host cannot check', () => {
  it('reads outcome unchecked, not disagrees, and the chain unverifiable', () => {
    const chainKey = base.exportMetadata.recordId;
    const spec = { chainKey, position: 2, tip: String(base.entries[1]?.integrity.payloadHash), iat: JUDGED_THROUGH - 100 };
    const pin = { trustAnchors: [`sha256:${key.digest}`, `sha256:${es.digest}`] };
    const cp = { id: 'c2', recordId: chainKey, chain: 'record', chainPosition: 2, payloadHash: spec.tip, coseSign1: checkpointEnvelope(es, spec), signingKeyId: es.kid, createdAt: READ_AT };
    const r = verifyBulkExport([page()], { ...pin, exportDate: READ_AT, checkpoints: [{ data: [cp] }] });
    const chain = r.chains.find((c) => c.chainKey === chainKey);
    expect(chain?.heldTo.checkpoints.map((o) => o.outcome)).toEqual(['unchecked']);
    expect(chain?.heldTo.checkpoints[0]?.detail).toMatch(/could NOT BE CHECKED|cannot compute/);
    expect(chain?.result.verdict).toBe('unverifiable');
    expect(r.verdict).toBe('unverifiable');
  });
});
