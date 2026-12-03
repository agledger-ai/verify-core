import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { resolveKeyAlgorithm, runtimeCanCompute, sha256Hex, verifyCoseSign1, verifySignatureBytes } from '../primitives.js';
import { buildKeyRegistry, verifyChain } from '../chain.js';
import type { NormalizedEntry, VerificationKey } from '../chain.js';
import { ML_DSA_44_KAT, ML_DSA_65_KAT, ML_DSA_87_KAT } from '../ml-dsa-kats.js';

/**
 * ML-DSA (FIPS 204) vault keys: pure ML-DSA with an empty context over the
 * COSE Sig_structure, COSE alg -48/-49/-50, SPKI keys. The algorithm comes
 * from the key, the header alg is only asserted equal, and the unsigned
 * sentinel is all zeros at the parameter set's own signature length.
 */

const KEY_ID = '0011223344556677';
const KAT_MESSAGE = Buffer.from('AGLedger verifier runtime known-answer test', 'utf8');

const SETS = [
  { type: 'ml-dsa-44', name: 'ML-DSA-44', alg: -48, sigLength: 2420, kat: ML_DSA_44_KAT },
  { type: 'ml-dsa-65', name: 'ML-DSA-65', alg: -49, sigLength: 3309, kat: ML_DSA_65_KAT },
  { type: 'ml-dsa-87', name: 'ML-DSA-87', alg: -50, sigLength: 4627, kat: ML_DSA_87_KAT },
] as const;

function spkiBase64(publicKey: KeyObject): string {
  return (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
}

function envelope(alg: number, sign: (tbs: Uint8Array) => Uint8Array, opts: { position?: number; previousHash?: string | null; payload?: unknown; signature?: Uint8Array } = {}): Uint8Array {
  const protectedMap = new Map<number, unknown>([
    [1, alg],
    [4, Buffer.from(KEY_ID, 'hex')],
    [-65537, new Map<number, unknown>([[1, opts.position ?? 1], [2, opts.previousHash ? Buffer.from(opts.previousHash, 'hex') : null]])],
  ]);
  const protectedBstr = cborEncode(protectedMap, rfc8949EncodeOptions);
  const payloadBstr = cborEncode(opts.payload ?? { predicate: {} }, rfc8949EncodeOptions);
  const tbs = cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions);
  const body = cborEncode([protectedBstr, new Map(), payloadBstr, opts.signature ?? sign(tbs)], rfc8949EncodeOptions);
  return new Uint8Array([0xd2, ...body]);
}

const entry = (env: Uint8Array, position: number, previousHash: string | null): NormalizedEntry => ({
  scopeId: 'ml-dsa-test',
  chainPosition: position,
  payloadHash: sha256Hex(env),
  previousHash,
  coseSign1: Buffer.from(env).toString('base64'),
  signingKeyId: KEY_ID,
});

describe.each(SETS)('$name', ({ type, name, alg, sigLength, kat }) => {
  const kp = generateKeyPairSync(type);
  const spki = spkiBase64(kp.publicKey);
  const sign = (tbs: Uint8Array) => new Uint8Array(cryptoSign(null, tbs, kp.privateKey));

  it('resolves from the SPKI and this host computes it', () => {
    const resolved = resolveKeyAlgorithm(spki);
    expect(resolved).toMatchObject({ name, coseAlgs: [alg], signatureLength: sigLength, verifiable: true });
    expect(typeof resolved === 'object' && runtimeCanCompute(resolved)).toBe(true);
  });

  it('its known-answer vector verifies, and a flipped bit does not', () => {
    const sig = Buffer.from(kat.signatureBase64, 'base64');
    expect(verifySignatureBytes(kat.spkiBase64, KAT_MESSAGE, sig)).toBe(true);
    sig[0] ^= 1;
    expect(verifySignatureBytes(kat.spkiBase64, KAT_MESSAGE, sig)).toBe(false);
  });

  it('a signed envelope verifies; a changed payload or signature is invalid', () => {
    expect(verifyCoseSign1(envelope(alg, sign), spki)).toBe('ok');
    const forged = envelope(alg, sign, { signature: sign(new Uint8Array([1])) });
    expect(verifyCoseSign1(forged, spki)).toBe('invalid');
    const bytes = envelope(alg, sign);
    bytes[bytes.length - 1] ^= 1;
    expect(verifyCoseSign1(bytes, spki)).toBe('invalid');
  });

  it('the header alg must equal the key\'s: EdDSA or another ML-DSA label is alg-mismatch', () => {
    expect(verifyCoseSign1(envelope(-8, sign), spki)).toBe('alg-mismatch');
    expect(verifyCoseSign1(envelope(alg === -49 ? -48 : -49, sign), spki)).toBe('alg-mismatch');
  });

  it('the unsigned sentinel is zeros at this set\'s length, and 64 zero bytes are a forged signature', () => {
    expect(verifyCoseSign1(envelope(alg, sign, { signature: new Uint8Array(sigLength) }), spki)).toBe('unsigned');
    expect(verifyCoseSign1(envelope(alg, sign, { signature: new Uint8Array(64) }), spki)).toBe('invalid');
  });

  it('a chain under the key verifies', () => {
    const first = envelope(alg, sign, { position: 1 });
    const second = envelope(alg, sign, { position: 2, previousHash: sha256Hex(first) });
    const key: VerificationKey = { keyId: KEY_ID, spkiBase64: spki, source: 'supplied' };
    const result = verifyChain([entry(first, 1, null), entry(second, 2, sha256Hex(first))], buildKeyRegistry([key]));
    expect(result.valid).toBe(true);
    expect(result.entries.map((e) => e.signature)).toEqual(['ok', 'ok']);
  });
});
