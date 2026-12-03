import { describe, it, expect, vi } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';

/**
 * A Node.js 24 build older than its ML-DSA support cannot LOAD an ML-DSA key.
 * The package's engines range admits those builds, so an ML-DSA-signed chain
 * verified there must read as "not verified on this host" (an algorithm gap),
 * never as a forged signature, while garbage key bytes still read as tamper.
 * Simulated by refusing ML-DSA SPKI keys at createPublicKey, which is where an
 * older OpenSSL refuses them; everything else stays real.
 */
/** AlgorithmIdentifier up to the parameter-set byte (OID 2.16.840.1.101.3.4.3.x), after the 4-byte outer header. */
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

const { verifyCoseSign1, describeUnsupportedAlgorithm, resolveKeyAlgorithm } = await import('../primitives.js');

describe('an ML-DSA key this Node.js build cannot load', () => {
  const kp = generateKeyPairSync('ml-dsa-65');
  const spki = (kp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
  const protectedBstr = cborEncode(new Map<number, unknown>([[1, -49], [4, Buffer.from('0011223344556677', 'hex')]]), rfc8949EncodeOptions);
  const payloadBstr = cborEncode({ predicate: {} }, rfc8949EncodeOptions);
  const tbs = cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions);
  const env = new Uint8Array([0xd2, ...cborEncode([protectedBstr, new Map(), payloadBstr, cryptoSign(null, tbs, kp.privateKey)], rfc8949EncodeOptions)]);

  it('the simulation holds: the key does not load', () => {
    expect(resolveKeyAlgorithm(spki)).toBe('unparseable');
  });

  it('reads as an unsupported algorithm, not an invalid signature', () => {
    expect(verifyCoseSign1(env, spki)).toBe('unsupported-key-algorithm');
    expect(describeUnsupportedAlgorithm(spki)).toMatch(/commits to ML-DSA-65.*upgrade Node\.js.*NOT tamper evidence/s);
  });

  it('bytes that only start like an ML-DSA key are still tamper', () => {
    const truncated = Buffer.from(spki, 'base64').subarray(0, 1000).toString('base64');
    expect(verifyCoseSign1(env, truncated)).toBe('invalid');
  });
});
