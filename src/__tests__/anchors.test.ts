import { randomBytes, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  anchorObjectKeyOfPath,
  compareCheckpointAnchors,
  placeSignedIat,
  rewindAcknowledgementOf,
  type AnchorChainView,
  type AnchorDocumentInput,
  type AnchorVerdict,
} from '../anchors.js';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import type { KeyRegistry, VerificationKey } from '../chain.js';
import { sha256Hex } from '../primitives.js';
import {
  acknowledgedRewind,
  anchorDocument,
  checkpointEnvelope,
  exportUnder,
  JUDGED_THROUGH,
  objectKeyOf,
  PLATFORM_OPS,
  restoreEpochEnvelope,
  type CheckpointSpec,
} from './anchor-fixtures.js';
import { load } from './export-fixtures.js';
import { makeKey, type TestKey } from './key-statements-helpers.js';

const key = makeKey();
const base = exportUnder(key);
const RECORD = base.exportMetadata.recordId;
const tipAt = (exp: RecordAuditExportInput, p: number): string => exp.entries[p - 1]?.integrity.payloadHash as string;
const fresh = (): RecordAuditExportInput => structuredClone(base);
const spec = (over: Partial<CheckpointSpec> = {}): CheckpointSpec => ({ chainKey: RECORD, position: 2, tip: tipAt(base, 2), iat: JUDGED_THROUGH - 100, ...over });
const doc = (s: CheckpointSpec, signer: TestKey = key, source = `anchor-${s.position}.json`): AnchorDocumentInput => ({ source, document: anchorDocument(signer, s), objectKey: objectKeyOf(s) });
const hex = (): string => randomBytes(32).toString('hex');
const ack = acknowledgedRewind;

function run(exp: RecordAuditExportInput, docs: AnchorDocumentInput[]) {
  return verifyAuditExport(exp, { anchorDocuments: docs });
}
const only = (verdicts: AnchorVerdict[]): AnchorVerdict => {
  expect(verdicts).toHaveLength(1);
  return verdicts[0] as AnchorVerdict;
};

describe('anchors on an export', () => {
  it('is skipped with no documents, and the export reads as before', () => {
    const r = verifyAuditExport(fresh());
    expect(r.optionalChecks.anchors).toBe('skipped_no_input');
    expect(r.anchors.verdicts).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.verdict).toBe('unanchored');
  });

  it('agrees with an anchor whose signed tip is the entry at its position', () => {
    const r = run(fresh(), [doc(spec())]);
    expect(r.valid).toBe(true);
    expect(r.optionalChecks.anchors).toBe('applied');
    expect(only(r.anchors.verdicts)).toMatchObject({ kind: 'agree', how: 'same_tip', position: 2, unsignedDisagreements: [] });
    expect(r.anchors.counts).toEqual({ agree: 1, disagree: 0, accounted: 0, notComparable: 0 });
    expect(r.anchors.judgedThroughIat).toBe(JUDGED_THROUGH);
  });

  it('reads same_bytes when the anchor holds the embedded checkpoint, and places the embedded checkpoint in the bucket', () => {
    const exp = fresh();
    const s = spec({ position: 3, tip: tipAt(exp, 3) });
    const d = doc(s);
    const cose = (d.document as { coseSign1: string }).coseSign1;
    exp.exportMetadata.checkpointEvidence = {
      ...exp.exportMetadata.checkpointEvidence,
      coverage: 'tip_covered',
      coveredThroughPosition: 3,
      uncoveredFromPosition: null,
      uncoveredEntries: 0,
      checkpoint: { id: randomUUID(), chainPosition: 3, chainTipHash: `sha256:${s.tip}`, signingKeyId: key.kid, createdAt: '2026-12-03T08:10:05.000Z', coseSign1: cose, coseSign1Sha256: sha256Hex(Buffer.from(cose, 'base64')) },
      anchor: { instanceId: 'default', chainPrefix: `vault-anchors/default/${RECORD}/`, objectKey: objectKeyOf(s), documentVersion: 2, pending: false, pendingSince: null, pendingAttempts: 0 },
    };
    const r = run(exp, [d]);
    expect(r.brokenAt).toBeUndefined();
    expect(r.checkpointEvidence.state).toBe('verified');
    expect(only(r.anchors.verdicts)).toMatchObject({ kind: 'agree', how: 'same_bytes', position: 3 });
    expect(r.anchors.embeddedCheckpoint).toEqual({ position: 3, objectKey: objectKeyOf(s), found: 'same_bytes', source: d.source });

    // A checkpoint re-signed over the same tip, as after a restore.
    const resigned = run(exp, [doc({ ...s, iat: s.iat - 5 })]);
    expect(resigned.anchors.embeddedCheckpoint?.found).toBe('same_tip');
    // Documents for the chain, none at the checkpoint's position.
    expect(run(exp, [doc(spec())]).anchors.embeddedCheckpoint?.found).toBe('absent');
  });

  it('fails ANCHOR_CHAIN_CUT on an anchor above the last entry', () => {
    const r = run(fresh(), [doc(spec({ position: 5, tip: hex() }))]);
    expect(r.valid).toBe(false);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_CUT', position: 5 });
    expect(only(r.anchors.verdicts)).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT' });
  });

  it('fails ANCHOR_CHAIN_REWRITTEN on an anchor whose tip is not the entry at its position', () => {
    const r = run(fresh(), [doc(spec({ tip: hex() }))]);
    expect(r.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_REWRITTEN', position: 2 });
    expect(r.verdict).toBe('failed');
  });

  it('fails ANCHOR_FORK on two verified anchors at one position over different tips', () => {
    const r = run(fresh(), [doc(spec(), key, 'a.json'), doc(spec({ tip: hex(), iat: JUDGED_THROUGH - 50 }), key, 'b.json')]);
    expect(r.brokenAt?.code).toBe('ANCHOR_FORK');
    expect(r.anchors.verdicts.map((v) => v.kind === 'disagree' && v.code)).toEqual(['ANCHOR_FORK', 'ANCHOR_FORK']);
    expect(r.anchors.findings.filter((f) => f.code === 'ANCHOR_FORK')).toHaveLength(1);
  });

  it('judges a fork whatever the read time, since a position is anchored once', () => {
    const r = run(fresh(), [doc(spec(), key, 'a.json'), doc(spec({ tip: hex(), iat: JUDGED_THROUGH + 500 }), key, 'b.json')]);
    expect(r.brokenAt?.code).toBe('ANCHOR_FORK');
  });

  describe('an acknowledgement of lost history', () => {
    const cut = spec({ position: 5, tip: hex() });
    const withAck = (lo: number, hi: number, iat: number, chainKey = RECORD): RecordAuditExportInput => {
      const exp = fresh();
      const ev = exp.exportMetadata.checkpointEvidence as Record<string, unknown>;
      ev['acknowledgedRewinds'] = [ack(key, { position: 7, iat, coveredFindings: [{ recordId: chainKey, lo, hi, finding: 'rewound' }] }, RECORD)];
      return exp;
    };

    it('accounts for a cut it covers, signed after the anchor', () => {
      const r = run(withAck(3, 5, cut.iat + 1), [doc(cut)]);
      expect(r.brokenAt).toBeUndefined();
      expect(r.valid).toBe(true);
      expect(r.acknowledgedRewinds).toMatchObject({ applicability: 'applied', present: 1, verified: 1, linkChecked: false });
      const v = only(r.anchors.verdicts);
      expect(v).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT', acknowledgement: { chainPosition: 7, linkChecked: false } });
      expect(v.detail).toMatch(/established only by a dump of that chain/);
    });

    it('accounts for a rewrite and a fork', () => {
      expect(only(run(withAck(1, 2, cut.iat + 1), [doc(spec({ tip: hex() }))]).anchors.verdicts)).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_REWRITTEN' });
      const forked = run(withAck(1, 2, JUDGED_THROUGH - 10), [doc(spec(), key, 'a.json'), doc(spec({ tip: hex(), iat: JUDGED_THROUGH - 20 }), key, 'b.json')]);
      expect(forked.valid).toBe(true);
      expect(forked.anchors.counts.accounted).toBe(2);
      // Signed before the later of the two documents, it covers neither.
      const early = run(withAck(1, 2, JUDGED_THROUGH - 30), [doc(spec(), key, 'a.json'), doc(spec({ tip: hex(), iat: JUDGED_THROUGH - 20 }), key, 'b.json')]);
      expect(early.brokenAt?.code).toBe('ANCHOR_FORK');
    });

    it('covers nothing signed in the anchor\'s second or before it, outside (lo, hi], with lo above the last entry, or for another chain', () => {
      for (const exp of [
        withAck(3, 5, cut.iat),
        withAck(3, 5, cut.iat - 60),
        withAck(5, 9, cut.iat + 1),
        withAck(3, 4, cut.iat + 1),
        withAck(4, 9, cut.iat + 1),
      ]) {
        expect(run(exp, [doc(cut)]).brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
      }
      const other = fresh();
      (other.exportMetadata.checkpointEvidence as Record<string, unknown>)['acknowledgedRewinds'] = [
        { ...ack(key, { position: 7, iat: cut.iat + 1, coveredFindings: [{ recordId: randomUUID(), lo: 3, hi: 5, finding: 'rewound' }] }, RECORD) },
      ];
      expect(run(other, [doc(cut)]).brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
    });

    it('fails REWIND_ACKNOWLEDGEMENT_INVALID on an unsigned copy that is not the signed findings, and then covers nothing', () => {
      const exp = withAck(3, 5, cut.iat + 1);
      const item = (exp.exportMetadata.checkpointEvidence as { acknowledgedRewinds: Array<{ coveredRanges: Array<{ hi: number }> }> }).acknowledgedRewinds[0];
      if (!item?.coveredRanges[0]) throw new Error('fixture');
      item.coveredRanges[0].hi = 9;
      const r = run(exp, [doc(cut)]);
      expect(r.acknowledgedRewinds.items[0]).toMatchObject({ state: 'failed' });
      expect(r.brokenAt?.code).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
      expect(r.anchors.findings.map((f) => f.code)).toContain('ANCHOR_CHAIN_CUT');
      // Without anchor documents the acknowledgement still fails on its own.
      expect(verifyAuditExport(exp).brokenAt?.code).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
    });

    it('fails a row that names another position or key than its envelope, a forged signature, a foreign key, and an envelope that is no RESTORE_EPOCH', () => {
      const edit = (f: (item: Record<string, unknown>) => void) => {
        const exp = withAck(3, 5, cut.iat + 1);
        f((exp.exportMetadata.checkpointEvidence as { acknowledgedRewinds: Array<Record<string, unknown>> }).acknowledgedRewinds[0] as Record<string, unknown>);
        return verifyAuditExport(exp).brokenAt?.code;
      };
      expect(edit((i) => { i['chainPosition'] = 8; })).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
      expect(edit((i) => {
        const b = Buffer.from(i['coseSign1'] as string, 'base64');
        b[b.length - 1] = (b.at(-1) as number) ^ 1;
        i['coseSign1'] = b.toString('base64');
      })).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
      const stranger = makeKey();
      expect(edit((i) => {
        const forged = ack(stranger, { position: 7, iat: cut.iat + 1, coveredFindings: [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }] }, RECORD);
        Object.assign(i, forged);
      })).toBe('CHAIN_SIGNATURE_MISSING_KEY');
      expect(edit((i) => { i['coseSign1'] = base.entries[0]?.integrity.coseSign1; })).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
      expect(edit((i) => { delete i['coveredRanges']; })).toBe('REWIND_ACKNOWLEDGEMENT_INVALID');
    });

    it('reads the signed findings with rewindAcknowledgementOf, and null for an envelope that carries none', () => {
      const { coseSign1 } = restoreEpochEnvelope(key, { position: 4, iat: 1796285600, coveredFindings: [{ recordId: RECORD, lo: 1, hi: 2, finding: 'fork' }] });
      expect(rewindAcknowledgementOf(Buffer.from(coseSign1, 'base64'), 'e', 'verified', true)).toEqual({
        entryId: 'e', chainPosition: 4, state: 'verified', iat: 1796285600, coveredFindings: [{ recordId: RECORD, lo: 1, hi: 2, finding: 'fork' }], linkChecked: true,
      });
      expect(rewindAcknowledgementOf(Buffer.from(base.entries[0]?.integrity.coseSign1 as string, 'base64'), null, 'verified', true)).toBeNull();
      expect(PLATFORM_OPS).toBe('00000000-0000-0000-0000-000000000000');
    });
  });

  describe('documents that are not compared', () => {
    const reasonOf = (d: AnchorDocumentInput, exp = fresh()) => {
      const r = run(exp, [d]);
      expect(r.valid).toBe(true);
      const v = only(r.anchors.verdicts);
      return v.kind === 'not_comparable' ? v.reason : v.kind;
    };

    it('names the reason for each, and none fails the verdict', () => {
      const s = spec();
      const good = anchorDocument(key, s);
      expect(reasonOf({ source: 'x', document: { hello: 'world' } })).toBe('not_an_anchor_document');
      expect(reasonOf({ source: 'x', document: [1, 2] })).toBe('not_an_anchor_document');
      expect(reasonOf({ source: 'x', document: { version: 1, instanceId: 'default', recordId: RECORD, chainPosition: 2, payloadHash: s.tip, signature: 'AA==', signatureAlg: 'Ed25519', signingKeyId: key.kid, anchoredAt: '2026-12-03T08:00:00.000Z' } })).toBe('unsupported_document_version');
      expect(reasonOf({ source: 'x', document: { kind: 'scitt-tree-head', version: 1, orgId: randomUUID(), treeSize: 4 } })).toBe('scitt_head_document');
      expect(reasonOf({ source: 'x', document: good, objectKey: objectKeyOf({ ...s, position: 3 }) })).toBe('key_mismatch');
      expect(reasonOf({ source: 'x', document: good, objectKey: objectKeyOf(s, 'other-instance') })).toBe('key_mismatch');
      expect(reasonOf(doc(spec({ count: 7 })))).toBe('not_a_checkpoint');
      expect(reasonOf({ source: 'x', document: { ...good, coseSign1: base.entries[1]?.integrity.coseSign1 } })).toBe('not_a_checkpoint');
      expect(reasonOf(doc(spec({ chainKey: randomUUID() })))).toBe('other_chain');
      expect(reasonOf(doc(spec({ kid: '0000000000000000' })))).toBe('unsigned_checkpoint');
      expect(reasonOf(doc(spec(), makeKey()))).toBe('key_unknown');
      const forged = { ...good };
      const b = Buffer.from(forged.coseSign1 as string, 'base64');
      b[b.length - 1] = (b.at(-1) as number) ^ 1;
      forged.coseSign1 = b.toString('base64');
      expect(reasonOf({ source: 'x', document: forged })).toBe('signature_invalid');
      expect(reasonOf(doc(spec({ position: 5, tip: hex(), iat: JUDGED_THROUGH + 1 })))).toBe('signed_after_read');
      // A signature that does not verify is evidence of nothing, even of a cut.
      const cutForged = anchorDocument(key, spec({ position: 9, tip: hex() }));
      const c = Buffer.from(cutForged['coseSign1'] as string, 'base64');
      c[c.length - 1] = (c.at(-1) as number) ^ 1;
      expect(reasonOf({ source: 'x', document: { ...cutForged, coseSign1: c.toString('base64') } })).toBe('signature_invalid');
    });

    it('places an anchor by its signed iat, with 300 seconds of skew at each edge of the key window', () => {
      const exp = fresh();
      const activated = '2026-12-03T08:00:00.000Z';
      exp.exportMetadata.signingKeyWindows = { [key.kid]: { activatedAt: activated, retiredAt: null } };
      const at = Date.parse(activated) / 1000;
      expect(reasonOf(doc(spec({ iat: at - 301 })), exp)).toBe('outside_key_window');
      expect(only(run(exp, [doc(spec({ iat: at - 300 }))]).anchors.verdicts).kind).toBe('agree');
    });

    it('lists the unsigned fields that differ from the signed claim, and compares the signed claim', () => {
      const s = spec();
      const d = anchorDocument(key, s);
      const r = run(fresh(), [{ source: 'x', document: { ...d, payloadHash: hex(), signingKeyId: 'ffffffffffffffff', recordId: randomUUID(), chainPosition: 3 } }]);
      const v = only(r.anchors.verdicts);
      expect(v.kind).toBe('agree');
      expect(v.unsignedDisagreements).toHaveLength(4);
      expect(v.unsignedDisagreements.join(' ')).toMatch(/payloadHash .* where the checkpoint signs sha256:/);
      // A stored rewrite shows only in the signed claim.
      const lie = anchorDocument(key, spec({ tip: hex() }));
      const rr = run(fresh(), [{ source: 'x', document: { ...lie, payloadHash: s.tip } }]);
      expect(rr.brokenAt?.code).toBe('ANCHOR_CHAIN_REWRITTEN');
      expect(only(rr.anchors.verdicts).unsignedDisagreements[0]).toMatch(/^payloadHash/);
    });

    it('throws TypeError on an anchorDocuments option of the wrong shape', () => {
      expect(() => verifyAuditExport(fresh(), { anchorDocuments: {} as never })).toThrow(TypeError);
      expect(() => verifyAuditExport(fresh(), { anchorDocuments: [{ document: {} }] as never })).toThrow(TypeError);
    });
  });

  describe('compareCheckpointAnchors on its own', () => {
    const chain = (over: Partial<AnchorChainView> = {}): AnchorChainView => ({
      chainKey: RECORD,
      entries: base.entries.map((e) => ({ chainPosition: e.chainPosition as number, payloadHash: e.integrity.payloadHash })),
      lastEntryPosition: 3,
      judgedThroughIat: null,
      ...over,
    });
    const reg = (k: Partial<VerificationKey> = {}): KeyRegistry => new Map([[key.kid, { keyId: key.kid, spkiBase64: key.publicKey, source: 'embedded', ...k } as VerificationKey]]);

    it('is skipped_no_input with no documents', () => {
      expect(compareCheckpointAnchors([], chain(), reg())).toMatchObject({ applicability: 'skipped_no_input', verdicts: [] });
    });

    it('with no read time, judges an anchor at or below the last entry and lists one above it as no_read_time', () => {
      const below = compareCheckpointAnchors([doc(spec({ iat: JUDGED_THROUGH + 10_000, tip: hex() }))], chain(), reg());
      expect(below.findings.map((f) => f.code)).toEqual(['ANCHOR_CHAIN_REWRITTEN']);
      const above = compareCheckpointAnchors([doc(spec({ position: 4, tip: hex() }))], chain(), reg());
      expect(only(above.verdicts)).toMatchObject({ kind: 'not_comparable', reason: 'no_read_time' });
      expect(above.findings).toEqual([]);
      expect(above.applicability).toBe('not_checked');
      // A chain with nothing held is cut by any anchor judged against a read time.
      const empty = compareCheckpointAnchors([doc(spec({ position: 1 }))], chain({ entries: [], lastEntryPosition: null, judgedThroughIat: JUDGED_THROUGH }), reg());
      expect(empty.findings.map((f) => f.code)).toEqual(['ANCHOR_CHAIN_CUT']);
    });

    it('lists a key the walk does not anchor as key_unanchored, and one a distrusted-key entry sets aside as key_distrusted', () => {
      expect(only(compareCheckpointAnchors([doc(spec())], chain(), reg({ trust: 'unanchored' })).verdicts)).toMatchObject({ reason: 'key_unanchored' });
      const span = { cutoff: '2026-12-01T00:00:00.000Z', retiredAt: '2027-01-01T00:00:00.000Z' };
      expect(only(compareCheckpointAnchors([doc(spec({ tip: hex() }))], chain(), reg({ trust: 'unanchored', distrustSpan: span })).verdicts)).toMatchObject({ reason: 'key_distrusted' });
      expect(only(compareCheckpointAnchors([doc(spec())], chain(), reg({ activatedAt: '2026-01-01T00:00:00.000Z', retiredAt: '2026-06-01T00:00:00.000Z' })).verdicts)).toMatchObject({ reason: 'outside_key_window' });
    });

    it('places a signed iat with the skew, and names the distrust instant past it', () => {
      const k: VerificationKey = { keyId: 'k', spkiBase64: key.publicKey, source: 'embedded', activatedAt: '2026-12-03T08:00:00.000Z', retiredAt: '2026-12-03T09:00:00.000Z' };
      const at = (iso: string): number => Date.parse(iso) / 1000;
      expect(placeSignedIat(k, at('2026-12-03T07:55:00.000Z'), 'X').placement).toBe('inside');
      expect(placeSignedIat(k, at('2026-12-03T07:54:59.000Z'), 'X').placement).toBe('not-yet-active');
      expect(placeSignedIat(k, at('2026-12-03T09:05:00.000Z'), 'X').placement).toBe('inside');
      expect(placeSignedIat(k, at('2026-12-03T09:05:01.000Z'), 'X').placement).toBe('expired');
      expect(placeSignedIat(k, Number.MAX_VALUE, 'X').placement).toBe('unplaceable');
    });
  });

  it('recovers the bucket key from a copy of the bucket', () => {
    const k = `vault-anchors/default/${RECORD}/3.json`;
    expect(anchorObjectKeyOfPath(`backup/${k}`)).toBe(k);
    expect(anchorObjectKeyOfPath(`default/${RECORD}/3.json`)).toBe(k);
    expect(anchorObjectKeyOfPath('anchors/3.json')).toBeUndefined();
    expect(anchorObjectKeyOfPath(`default/not-a-uuid/3.json`)).toBeUndefined();
  });
});

describe('the coverage checkpointEvidence states', () => {
  it('holds every coverage field to the entries the export carries', () => {
    const r = verifyAuditExport(load('valid.json'));
    expect(r.checkpointCoverage).toEqual({ applicability: 'applied', checked: ['lastEntryPosition', 'coveredThroughPosition', 'coverage', 'uncoveredFromPosition', 'uncoveredEntries'] });
    // A coverage other than no_checkpoint beside no checkpoint is CHECKPOINT_ROW_MISSING, checked first.
    for (const [field, value] of [['uncoveredEntries', 2], ['uncoveredFromPosition', 2], ['coveredThroughPosition', 3], ['lastEntryPosition', 2]] as const) {
      const exp = load('valid.json');
      (exp.exportMetadata.checkpointEvidence as Record<string, unknown>)[field] = value;
      expect(verifyAuditExport(exp).brokenAt?.code, field).toBe('CHECKPOINT_COVERAGE_MISMATCH');
    }
  });

  it('fails CHAIN_POSITION_GAP when the last position it states is above the last entry carried', () => {
    const exp = load('valid.json');
    exp.entries.splice(2);
    exp.exportMetadata.totalEntries = 2;
    const r = verifyAuditExport(exp);
    expect(r.brokenAt).toMatchObject({ code: 'CHAIN_POSITION_GAP', position: 3 });
    expect(r.brokenAt?.detail).toMatch(/: entry 3 was cut from the export\.$/);
    const two = load('valid.json');
    two.entries.splice(1);
    two.exportMetadata.totalEntries = 1;
    expect(verifyAuditExport(two).brokenAt?.detail).toMatch(/: entries 2 through 3 were cut from the export\.$/);
  });

  it('is skipped on a block that states none of them', () => {
    const exp = load('valid.json');
    exp.exportMetadata.checkpointEvidence = { version: 1, checkpoint: null };
    expect(verifyAuditExport(exp).checkpointCoverage).toEqual({ applicability: 'skipped_no_input', checked: [] });
  });
});

describe('the embedded checkpoint is placed by its signed iat', () => {
  const embed = (iat: number, activatedAt: string) => {
    const exp = fresh();
    const s = spec({ position: 3, tip: tipAt(exp, 3), iat });
    const cose = checkpointEnvelope(key, s);
    exp.exportMetadata.signingKeyWindows = { [key.kid]: { activatedAt, retiredAt: null } };
    exp.exportMetadata.checkpointEvidence = {
      ...exp.exportMetadata.checkpointEvidence,
      coverage: 'tip_covered', coveredThroughPosition: 3, uncoveredFromPosition: null, uncoveredEntries: 0,
      checkpoint: { chainPosition: 3, chainTipHash: `sha256:${s.tip}`, signingKeyId: key.kid, createdAt: '2026-12-03T08:12:00.000Z', coseSign1: cose, coseSign1Sha256: sha256Hex(Buffer.from(cose, 'base64')) },
    };
    return verifyAuditExport(exp);
  };
  const activated = '2026-12-03T08:00:00.000Z';
  const at = Date.parse(activated) / 1000;

  it('inside the window with the skew, whatever its unsigned createdAt', () => {
    const r = embed(at - 300, activated);
    expect(r.checkpointEvidence.state).toBe('verified');
    expect(r.brokenAt).toBeUndefined();
  });

  it('fails CHECKPOINT_COVERAGE_MISMATCH on a coverage that is not the one its checkpoint and entries give', () => {
    const exp = fresh();
    const s = spec({ position: 3, tip: tipAt(exp, 3) });
    const cose = checkpointEnvelope(key, s);
    exp.exportMetadata.checkpointEvidence = {
      ...exp.exportMetadata.checkpointEvidence,
      coverage: 'tip_uncovered', coveredThroughPosition: 3, uncoveredFromPosition: null, uncoveredEntries: 0,
      checkpoint: { chainPosition: 3, chainTipHash: `sha256:${s.tip}`, signingKeyId: key.kid, createdAt: '2026-12-03T08:12:00.000Z', coseSign1: cose },
    };
    expect(verifyAuditExport(exp).brokenAt?.code).toBe('CHECKPOINT_COVERAGE_MISMATCH');
  });

  it('fails CHECKPOINT_KEY_NOT_YET_ACTIVE on a signed iat more than 300 seconds before activation', () => {
    expect(embed(at - 301, activated).brokenAt?.code).toBe('CHECKPOINT_KEY_NOT_YET_ACTIVE');
  });

  it('fails CHECKPOINT_CLAIM_MISMATCH on a count or range that is not its position', () => {
    const exp = fresh();
    const s = spec({ position: 3, tip: tipAt(exp, 3), count: 2 });
    const cose = checkpointEnvelope(key, s);
    exp.exportMetadata.checkpointEvidence = {
      ...exp.exportMetadata.checkpointEvidence,
      coverage: 'tip_covered', coveredThroughPosition: 3, uncoveredFromPosition: null, uncoveredEntries: 0,
      checkpoint: { chainPosition: 3, chainTipHash: `sha256:${s.tip}`, signingKeyId: key.kid, createdAt: '2026-12-03T08:12:00.000Z', coseSign1: cose },
    };
    expect(verifyAuditExport(exp).brokenAt).toMatchObject({ code: 'CHECKPOINT_CLAIM_MISMATCH' });
    expect(verifyAuditExport(exp).brokenAt?.detail).toMatch(/signed count 2/);
  });
});
