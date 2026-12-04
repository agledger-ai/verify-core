import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createHash, generateKeyPairSync } from 'node:crypto';

// Counts the counterfactual reruns, which a capable host must never start.
const reruns = vi.hoisted(() => ({ count: 0 }));
vi.mock('../primitives.js', async () => {
  const actual = await vi.importActual<typeof import('../primitives.js')>('../primitives.js');
  return {
    ...actual,
    verifyAsIfHostComputed: <T>(run: () => T): T => {
      reruns.count++;
      return actual.verifyAsIfHostComputed(run);
    },
  };
});

const { verifyAuditExport } = await import('../audit-export.js');
const { load, ed25519HistoryEs384Successor } = await import('./export-fixtures.js');

beforeEach(() => {
  reruns.count = 0;
});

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
      expect(reruns.count).toBe(0);
    });
  }
});


describe('on a host that computes every algorithm this build supports', () => {
  const RETIRED = '2026-12-04T00:00:00.000000Z';
  it('a Server that moved from Ed25519 to ES384 reads as before under every pin, and no counterfactual rerun starts', () => {
    for (const f of [
      ed25519HistoryEs384Successor({ retiredAt: RETIRED }),
      ed25519HistoryEs384Successor({ retiredAt: '2026-09-03T00:00:00.000000Z', entriesUnder: 'ES384' }),
    ]) {
      expect(verifyAuditExport(f.exp).verdict).toBe('unanchored');
      for (const pins of [[f.edPin], [f.pin], [f.pin, f.edPin]]) {
        const r = verifyAuditExport(f.exp, { trustAnchors: pins });
        expect(r.verdict).toBe('trusted');
        expect(r.uncomputable).toEqual({ count: 0, algorithms: [], consequences: [] });
      }
      const altered = structuredClone(f.exp);
      altered.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
      expect(verifyAuditExport(altered, { trustAnchors: [f.edPin] }).verdict).toBe('failed');
    }
    expect(reruns.count).toBe(0);
  });
});
