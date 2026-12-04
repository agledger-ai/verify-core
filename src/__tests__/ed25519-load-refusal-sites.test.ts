import { describe, it, expect, vi } from 'vitest';

/**
 * A host that refuses an Ed25519 key at LOAD (the OpenSSL FIPS provider on
 * some builds), at every site that judges a key before computing under it:
 * a batched entry's own key and a batch head's key. Each must read the key as
 * the algorithm its bytes declare, refused by this host, exactly as an
 * entry's signature does: CHAIN_UNSUPPORTED_ALGORITHM outside the
 * counterfactual rerun, verified inside it. Garbage key bytes and a key of a
 * type this build cannot compute read as they always have.
 */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const refusesEd25519 = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    if (key instanceof Uint8Array) return key.length === 44 && Buffer.from(key).subarray(0, 12).equals(ED25519_SPKI_PREFIX);
    if (key !== null && typeof key === 'object' && (key as { asymmetricKeyType?: string }).asymmetricKeyType === 'ed25519') return true;
    return key !== null && typeof key === 'object' && (key as { crv?: string }).crv === 'Ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    createPublicKey: (input: unknown) => {
      if (refusesEd25519(input)) {
        throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported: Failed to read asymmetric key'), { code: 'ERR_OSSL_UNSUPPORTED' });
      }
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      if (refusesEd25519(key)) throw Object.assign(new Error('operation not supported for this keytype'), { code: 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE' });
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { generateKeyPairSync } = await import('node:crypto');
const { resolveKeyAlgorithm } = await import('../primitives.js');
const { verifyAuditExport } = await import('../audit-export.js');
const { batched, pins } = await import('./batched-fixtures.js');
const { makeKey } = await import('./key-statements-helpers.js');

const codes = (r: { entries: Array<{ code?: string }> }) => new Set(r.entries.map((e) => e.code));

describe('a batched Ed25519 export on a host that refuses the key at load', () => {
  it('the simulation holds: the key does not load', () => {
    expect(resolveKeyAlgorithm(makeKey('Ed25519').publicKey)).toBe('unparseable');
  });

  it('reads every entry as could-not-compute, and the result unverifiable, pinned or not', () => {
    const b = batched(makeKey('Ed25519'));
    for (const trustAnchors of [undefined, pins(b)]) {
      const r = verifyAuditExport(b.exp, trustAnchors ? { trustAnchors } : {});
      expect(codes(r)).toEqual(new Set(['CHAIN_UNSUPPORTED_ALGORITHM']));
      expect(r.verdict).toBe('unverifiable');
      expect(r.uncomputable.algorithms).toEqual([{ algorithm: 'Ed25519', cause: 'host' }]);
    }
  });

  it('with an entry hash altered, is failed', () => {
    const b = batched(makeKey('Ed25519'));
    b.exp.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
    expect(verifyAuditExport(b.exp, { trustAnchors: pins(b) }).verdict).toBe('failed');
  });

  it('entries under an ES384 key, covered by a head an Ed25519 key signed, read could-not-compute', () => {
    const b = batched(makeKey('ES384'), makeKey('Ed25519'));
    const r = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(codes(r)).toEqual(new Set(['CHAIN_UNSUPPORTED_ALGORITHM']));
    expect(r.verdict).toBe('unverifiable');
  });

  it('an Ed25519 entry key covered by an ES384 head reads as that head decides: verified', () => {
    const b = batched(makeKey('Ed25519'), makeKey('ES384'));
    const r = verifyAuditExport(b.exp, { trustAnchors: pins(b) });
    expect(r.entries.every((e) => e.valid)).toBe(true);
  });

  it('a garbage key in the Ed25519 shape still reads as tamper, not as a refusal', () => {
    const b = batched(makeKey('Ed25519'));
    const kid = b.entryKey.kid;
    const raw = Buffer.from(b.exp.exportMetadata.signingPublicKeys![kid]!, 'base64');
    b.exp.exportMetadata.signingPublicKeys![kid] = raw.subarray(0, 40).toString('base64');
    const r = verifyAuditExport(b.exp);
    expect(r.verdict).toBe('failed');
    expect(codes(r).has('CHAIN_UNSUPPORTED_ALGORITHM')).toBe(false);
  });

  it('a key of a type this build cannot compute in its place still reads failed', () => {
    const b = batched(makeKey('Ed25519'));
    b.exp.exportMetadata.signingPublicKeys![b.entryKey.kid] = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const r = verifyAuditExport(b.exp);
    expect(r.verdict).toBe('failed');
    expect(r.uncomputable.algorithms).toEqual([{ algorithm: null, cause: 'build' }]);
  });
});
