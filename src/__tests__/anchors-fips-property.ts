import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { describe, expect, it } from 'vitest';
import type { AnchorDocumentInput } from '../anchors.js';
import type { RecordAuditExportInput, verifyAuditExport as VerifyAuditExport } from '../audit-export.js';
import { acknowledgedRewind, anchorDocument, exportUnder, JUDGED_THROUGH, objectKeyOf, type CheckpointSpec } from './anchor-fixtures.js';
import { makeKey } from './key-statements-helpers.js';

/**
 * Anchors and acknowledgements on a host that refuses Ed25519, however the
 * mock around the caller refuses it. The chain is signed under ES256, which
 * the host computes; the anchors and acknowledgements under test are signed
 * under an Ed25519 key the export also publishes.
 *
 * - an anchor this host cannot verify is evidence neither way: an agreement
 *   and a cut both read `unverifiable`, never `trusted` nor `failed`;
 * - the checks that need no computation (signature length, key window) run
 *   first and read the same as on any host;
 * - a cut shown by an anchor the host verified fails, beside any refusal;
 * - an acknowledgement this host cannot verify accounts for nothing, and the
 *   cut it would cover reads `unverifiable`.
 */
export function anchorsFipsProperty(verify: typeof VerifyAuditExport): void {
  const es = makeKey('ES256');
  const ed = makeKey('Ed25519');
  const base = exportUnder(es);
  base.exportMetadata.signingPublicKeys = { ...base.exportMetadata.signingPublicKeys, [ed.kid]: ed.publicKey };
  const RECORD = base.exportMetadata.recordId;
  const tip2 = base.entries[1]?.integrity.payloadHash as string;
  const spec = (over: Partial<CheckpointSpec> = {}): CheckpointSpec => ({ chainKey: RECORD, position: 2, tip: tip2, iat: JUDGED_THROUGH - 100, ...over });
  const doc = (s: CheckpointSpec, signer = ed, source = `${s.position}.json`): AnchorDocumentInput => ({ source, document: anchorDocument(signer, s), objectKey: objectKeyOf(s) });
  const cut = spec({ position: 5, tip: 'ab'.repeat(32) });
  const run = (docs: AnchorDocumentInput[], exp: RecordAuditExportInput = structuredClone(base)) => verify(exp, { anchorDocuments: docs });

  describe('anchors on a host that refuses Ed25519', () => {
    it('reads the chain trusted to its own key before any anchor is given', () => {
      expect(run([]).valid).toBe(true);
    });

    it('an agreeing anchor it cannot verify reads unverifiable, with what it would show', () => {
      const r = run([doc(spec())]);
      expect(r.verdict).toBe('unverifiable');
      expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'unsupported_algorithm', ifVerified: 'agree' });
      expect(r.uncomputable.count).toBeGreaterThan(0);
    });

    it('a cut only an anchor it cannot verify shows reads unverifiable, never failed', () => {
      const r = run([doc(cut)]);
      expect(r.verdict).toBe('unverifiable');
      expect(r.brokenAt?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      expect(r.anchors.verdicts[0]).toMatchObject({ reason: 'unsupported_algorithm', ifVerified: 'ANCHOR_CHAIN_CUT' });
    });

    it('a signature of the wrong length and a signed iat outside the window are judged before the host is asked', () => {
      const d = anchorDocument(ed, spec());
      const [prot, unprot, payload, sig] = cborDecode(Buffer.from(d['coseSign1'] as string, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array, Uint8Array];
      const short = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, unprot, payload, sig.subarray(1)], rfc8949EncodeOptions))]).toString('base64');
      const r = run([{ source: 'short.json', document: { ...d, coseSign1: short } }]);
      expect(r.anchors.verdicts[0]).toMatchObject({ reason: 'signature_invalid' });
      expect(r.verdict).toBe('unanchored');

      const exp = structuredClone(base);
      exp.exportMetadata.signingKeyWindows = { [ed.kid]: { activatedAt: '2026-12-03T09:00:00.000Z', retiredAt: null } };
      const w = run([doc(cut)], exp);
      expect(w.anchors.verdicts[0]).toMatchObject({ reason: 'outside_key_window' });
      expect(w.verdict).toBe('unanchored');
    });

    it('a cut an anchor it verified shows fails, beside an anchor it could not verify', () => {
      const r = run([doc(spec()), doc(cut, es, 'es-5.json')]);
      expect(r.verdict).toBe('failed');
      expect(r.brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
    });

    it('an acknowledgement it cannot verify accounts for nothing, and the cut it would cover reads unverifiable', () => {
      const exp = structuredClone(base);
      (exp.exportMetadata.checkpointEvidence as Record<string, unknown>)['acknowledgedRewinds'] = [
        acknowledgedRewind(ed, { position: 7, iat: cut.iat + 1, coveredFindings: [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }] }, RECORD),
      ];
      const r = run([doc(cut, es, 'es-5.json')], exp);
      expect(r.verdict).toBe('unverifiable');
      expect(r.acknowledgedRewinds.items[0]?.state).toBe('uncomputable');
      expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT', acknowledgementUncomputable: { chainPosition: 7 } });

      // Signed before the anchor, it would cover nothing even if verified: the cut fails.
      const early = structuredClone(base);
      (early.exportMetadata.checkpointEvidence as Record<string, unknown>)['acknowledgedRewinds'] = [
        acknowledgedRewind(ed, { position: 7, iat: cut.iat - 1, coveredFindings: [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }] }, RECORD),
      ];
      const f = run([doc(cut, es, 'es-5.json')], early);
      expect(f.verdict).toBe('failed');
      expect(f.brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
    });
  });
}
