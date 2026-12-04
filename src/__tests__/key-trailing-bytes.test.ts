import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { resolveKeyAlgorithm, verifyEd25519Bytes, verifySignatureBytes } from '../primitives.js';
import { verifyAuditExport } from '../audit-export.js';
import { load } from './export-fixtures.js';

const spki = (type: 'ed25519' | 'ec') =>
  type === 'ed25519'
    ? generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' })
    : generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ type: 'spki', format: 'der' });

/**
 * OpenSSL loads a key and ignores the bytes after it. Such input is not a key
 * the Server published, and it must read the same in every verifier: not a
 * public key, so a signature under it is CHAIN_SIGNATURE_INVALID.
 */
describe('key bytes with data after the SPKI structure', () => {
  it('a well-formed key resolves, and the same key with trailing bytes does not', () => {
    for (const type of ['ed25519', 'ec'] as const) {
      const der = spki(type);
      expect(typeof resolveKeyAlgorithm(der.toString('base64'))).toBe('object');
      expect(resolveKeyAlgorithm(Buffer.concat([der, randomBytes(32)]).toString('base64'))).toBe('unparseable');
    }
  });

  it('an Ed25519 SPKI prefix followed by 64 bytes is not a key', () => {
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), randomBytes(64)]);
    expect(resolveKeyAlgorithm(der.toString('base64'))).toBe('unparseable');
    expect(verifyEd25519Bytes(der.toString('base64'), new Uint8Array(1), new Uint8Array(64))).toBe(false);
    expect(verifySignatureBytes(der.toString('base64'), new Uint8Array(1), new Uint8Array(64))).toBe(false);
  });

  it('an export whose embedded key is such bytes fails CHAIN_SIGNATURE_INVALID', () => {
    const exp = load('valid.json');
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), randomBytes(64)]).toString('base64');
    const keys = exp.exportMetadata.signingPublicKeys as Record<string, string>;
    for (const id of Object.keys(keys)) keys[id] = der;
    const result = verifyAuditExport(exp);
    expect(result.verdict).toBe('failed');
    expect(result.brokenAt?.code).toBe('CHAIN_SIGNATURE_INVALID');
  });

  it('truncated or empty input is not a key', () => {
    expect(resolveKeyAlgorithm('')).toBe('unparseable');
    expect(resolveKeyAlgorithm(Buffer.from('30', 'hex').toString('base64'))).toBe('unparseable');
    expect(resolveKeyAlgorithm(spki('ed25519').subarray(0, 40).toString('base64'))).toBe('unparseable');
  });
});
