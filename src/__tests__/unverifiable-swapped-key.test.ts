import { describe, it, expect } from 'vitest';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { verifyAuditExport } from '../audit-export.js';
import { load } from './export-fixtures.js';

/**
 * On a host that computes every algorithm this build supports, no export reads
 * `unverifiable`: a key of a type this build cannot compute is asserted by the
 * export alone, so swapping one in cannot move a tampered export off `failed`.
 */
describe('an altered export whose embedded key is swapped for one this build cannot compute', () => {
  for (const type of ['x25519', 'rsa', 'ed448'] as const) {
    it(`reads failed with a ${type} key, unpinned`, () => {
      // The last entry's signature bit-flipped, its stored hash recomputed to
      // match, so the chain links and only the signature fails.
      const exp = load('valid.json');
      const last = exp.entries.at(-1)!;
      const raw = Buffer.from(last.integrity.coseSign1, 'base64');
      raw[raw.length - 1] = raw.at(-1)! ^ 0x01;
      last.integrity.coseSign1 = raw.toString('base64');
      last.integrity.payloadHash = createHash('sha256').update(raw).digest('hex');
      delete (exp.exportMetadata as Record<string, unknown>).checkpointEvidence;
      const tampered = verifyAuditExport(exp);
      expect(tampered.verdict).toBe('failed');
      expect(tampered.brokenAt?.code).toBe('CHAIN_SIGNATURE_INVALID');

      const spki = (type === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync(type as 'x25519'))
        .publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const m = exp.exportMetadata as Record<string, unknown>;
      const keys = m.signingPublicKeys as Record<string, string>;
      for (const kid of Object.keys(keys)) keys[kid] = spki;
      if (typeof m.signingPublicKey === 'string') m.signingPublicKey = spki;
      const r = verifyAuditExport(exp);
      // Every failure now reads could-not-compute, so failure codes alone
      // would call this unverifiable; the build cause keeps it failed.
      expect(r.entries.filter((e) => !e.valid).every((e) => e.code === 'CHAIN_UNSUPPORTED_ALGORITHM')).toBe(true);
      expect(r.keyTrust.findings).toEqual([]);
      expect(r.valid).toBe(false);
      expect(r.verdict).toBe('failed');
      expect(r.uncomputable.algorithms.every((a) => a.cause === 'build')).toBe(true);
    });
  }
});

