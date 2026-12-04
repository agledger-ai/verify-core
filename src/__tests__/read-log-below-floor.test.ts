import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * A Node.js 24 build below the package's floor, which cannot load an ML-DSA
 * key (simulated as `export-walk-below-floor.test.ts` does): a read log
 * signed under ML-DSA-87 reads as not verified on this host, with the runtime
 * marked.
 */
const ML_DSA_OID_PREFIX = Buffer.from('300b06096086480165030403', 'hex');

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isMlDsa = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    return key instanceof Uint8Array && Buffer.from(key).subarray(4, 16).equals(ML_DSA_OID_PREFIX);
  };
  return {
    ...actual,
    default: actual,
    createPublicKey: (input: unknown) => {
      if (isMlDsa(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { verifyOrgReadCheckpoint, verifyOrgReadLog, verifyOrgReadProof } = await import('../read-log.js');
const { NODE_FLOOR } = await import('../primitives.js');
const { proofOf, testLog } = await import('./read-log-fixtures.js');

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the read log verified below the Node.js floor', () => {
  const t = testLog(3, 'ML-DSA-87');

  it('reads unverifiable, with the runtime marked', () => {
    vi.spyOn(process, 'version', 'get').mockReturnValue('v24.5.0');
    const options = { publicKeys: t.keys, trustAnchors: [t.pin] };
    for (const r of [
      verifyOrgReadCheckpoint(t.checkpoint, options),
      verifyOrgReadProof(proofOf(t.hashes, 1), t.checkpoint, t.rows[1]!, options),
      verifyOrgReadLog(t.rows, [t.checkpoint], options),
    ]) {
      expect(r.verdict).toBe('unverifiable');
      expect(r.runtime).toEqual({ belowFloor: true, nodeVersion: 'v24.5.0', floor: NODE_FLOOR });
      expect(r.uncomputable.algorithms.map((a) => a.algorithm)).toContain('ML-DSA-87');
    }
  });

  it('carries no runtime marker at or above the floor', () => {
    expect(verifyOrgReadCheckpoint(t.checkpoint, { publicKeys: t.keys }).runtime).toBeUndefined();
  });
});
