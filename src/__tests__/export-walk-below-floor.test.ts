import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * A Node.js 24 build below the package's floor, which cannot load an ML-DSA
 * key (simulated as `ml-dsa-key-load-refusal.test.ts` does, with the reported
 * version set below the floor): walks signed under ML-DSA-87 read as not
 * verified on this host, never as tamper, and say why.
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

const { verifyBulkExport } = await import('../bulk-export.js');
const { verifySchemaChainExport } = await import('../schema-chain-export.js');
const { NODE_FLOOR } = await import('../primitives.js');
const { livePages, livePin } = await import('./bulk-fixtures.js');

afterEach(() => {
  vi.restoreAllMocks();
});

describe('walks verified below the Node.js floor', () => {
  it('read unverifiable, with the runtime marked', () => {
    vi.spyOn(process, 'version', 'get').mockReturnValue('v24.5.0');
    const bulk = verifyBulkExport(livePages('bulk-json'), { trustAnchors: [livePin()] });
    const schema = verifySchemaChainExport(livePages('schema-json'), { trustAnchors: [livePin()] });
    for (const r of [bulk, schema]) {
      expect(r.verdict).toBe('unverifiable');
      expect(r.runtime).toEqual({ belowFloor: true, nodeVersion: 'v24.5.0', floor: NODE_FLOOR });
      expect(r.uncomputable.count).toBeGreaterThan(0);
      expect(r.uncomputable.algorithms.map((a) => a.algorithm)).toContain('ML-DSA-87');
    }
  });

  it('carry no runtime marker at or above the floor', () => {
    expect(verifyBulkExport(livePages('bulk-json')).runtime).toBeUndefined();
  });
});
