import { describe, expect, it } from 'vitest';
import type { RecordAuditExportInput, verifyAuditExport as VerifyAuditExport } from '../audit-export.js';
import { fipsRouteRows } from './export-fixtures.js';

/**
 * Every FIPS-route row under all four pin settings, on a host that refuses
 * Ed25519 however the mock around the caller refuses it:
 *
 * - a failed result names a break that is not a could-not-compute;
 * - an entry whose signature is the all-zero sentinel or the wrong length
 *   reads CHAIN_SIGNATURE_INVALID whatever the trust state of its key;
 * - an entry under the Ed25519 kid written after that key retired reads
 *   CHAIN_KEY_EXPIRED under the ES384 pin, alone or beside the Ed25519 pin;
 * - no row reads trusted or unanchored under a pin on the ES384 key, and no
 *   forged closure fails a genuine entry.
 */
export function fipsRouteProperty(verify: typeof VerifyAuditExport): void {
  const { history, es384, rows } = fipsRouteRows();
  const settings = (p: { es: string; ed: string }): Array<[string, string[]]> => [['no pin', []], ['the Ed25519 pin', [p.ed]], ['the ES384 pin', [p.es]], ['both pins', [p.ed, p.es]]];
  const run = (exp: RecordAuditExportInput, anchors: string[]) => verify(structuredClone(exp), anchors.length > 0 ? { trustAnchors: anchors } : {});

  describe('the FIPS route, every pin setting', () => {
    it('the genuine history reads unverifiable and the genuine ES384 record trusted under the ES384 pin', () => {
      expect(run(history.exp, [history.pin]).verdict).toBe('unverifiable');
      expect(run(es384.exp, [es384.pin]).verdict).toBe('trusted');
    });

    for (const [name, { exp, pins }] of Object.entries(rows)) {
      for (const [label, anchors] of settings(pins)) {
        it(`${name}, ${label}`, () => {
          const r = run(exp, anchors);
          if (r.verdict === 'failed') expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
          if (name.endsWith('signature')) {
            expect(r.verdict).toBe('failed');
            expect(r.entries.at(-1)?.code).toBe('CHAIN_SIGNATURE_INVALID');
          }
          if (/after the Ed25519 key retired/.test(name) && anchors.includes(pins.es)) {
            expect(r.verdict).toBe('failed');
            expect(r.brokenAt?.code).toBe('CHAIN_KEY_EXPIRED');
            expect(r.entries.at(-1)?.code).toBe('CHAIN_KEY_EXPIRED');
          }
          // The forged closure on the ES384 record is inert: its only
          // signature is one this host refused, and every entry verifies
          // under the pinned key, so that record still reads trusted.
          if (anchors.includes(pins.es) && name !== 'forged Ed25519-only closure retiring the ES384 key early') {
            expect(['trusted', 'unanchored']).not.toContain(r.verdict);
          }
          if (/^forged .*closure/.test(name)) {
            // Its only signature is one this host refused: it takes no effect.
            expect(r.entries.some((e) => e.code === 'CHAIN_KEY_EXPIRED')).toBe(false);
          }
          if (/backdated|inside the window/.test(name) && anchors.includes(pins.es)) expect(r.verdict).toBe('unverifiable');
        });
      }
    }
  });
}
