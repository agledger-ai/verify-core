import { describe, expect, it, vi } from 'vitest';

/**
 * A host whose OpenSSL FIPS provider refuses Ed25519 at key LOAD, as
 * `fips-key-load-refusal.test.ts` simulates it: a bulk walk of Server-signed
 * Ed25519 entries reads as not verified on this host, never as tamper.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
  const refuses = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    if (key instanceof Uint8Array) return key.length === 44 && Buffer.from(key).subarray(0, 12).equals(ED25519_SPKI_PREFIX);
    return key !== null && typeof key === 'object' && (key as { crv?: string }).crv === 'Ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    createPublicKey: (input: unknown) => {
      if (refuses(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported: Failed to read asymmetric key'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { verifyBulkExport } = await import('../bulk-export.js');
const { ed25519BulkPage, ed25519Pin } = await import('./bulk-fixtures.js');

describe('a bulk walk on a host that refuses Ed25519 at key load', () => {
  it('reads unverifiable under the pin and without it, counting every entry it could not compute', () => {
    for (const options of [{ trustAnchors: [ed25519Pin()] }, {}]) {
      const r = verifyBulkExport(ed25519BulkPage(), options);
      expect(r.verdict).toBe('unverifiable');
      expect(r.chains).toHaveLength(3);
      expect(r.chains.every((c) => c.result.verdict === 'unverifiable')).toBe(true);
      expect(r.uncomputable.count).toBeGreaterThanOrEqual(5);
      expect(r.uncomputable.algorithms.map((a) => a.algorithm)).toContain('Ed25519');
    }
  });

  it('still fails a hash it can compute', () => {
    const page = ed25519BulkPage();
    page.data[1]!.payloadHash = '00'.repeat(32);
    const r = verifyBulkExport(page, { trustAnchors: [ed25519Pin()] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('CHAIN_HASH_MISMATCH');
  });
});
