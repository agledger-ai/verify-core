import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { AnchorDocumentInput } from '../anchors.js';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { acknowledgedRewind, anchorDocument, exportUnder, JUDGED_THROUGH, objectKeyOf, type CheckpointSpec } from './anchor-fixtures.js';
import { makeKey } from './key-statements-helpers.js';

/**
 * The read time an anchor above the last entry is judged through. The
 * export's own (`anchorsJudgedThroughIat`, `exportDate`) is unsigned: an
 * anchor it sets aside as signed after the read holds the verdict at best
 * `unanchored`, and only the caller's read time (`exportDate`) sets it aside
 * for good or fails it. A stated read time earlier than what the export holds
 * was signed fails EXPORT_READ_TIME_INVALID; the caller's throws.
 */
const key = makeKey();
const base = exportUnder(key);
const RECORD = base.exportMetadata.recordId;
const ENTRY_IAT = JUDGED_THROUGH + 1; // every entry of the corpus export signs this iat
const fresh = (): RecordAuditExportInput => structuredClone(base);
const hex = (): string => randomBytes(32).toString('hex');
const pin = { trustAnchors: [`sha256:${key.digest}`] };
const doc = (s: CheckpointSpec): AnchorDocumentInput => ({ source: `anchor-${s.position}.json`, document: anchorDocument(key, s), objectKey: objectKeyOf(s) });
const iso = (iat: number): string => new Date(iat * 1000).toISOString();
/** A cut: a checkpoint of position 5 (the export holds 3), signed after the export's own judged-through time. */
const cutAfterOwnRead = (): CheckpointSpec => ({ chainKey: RECORD, position: 5, tip: hex(), iat: JUDGED_THROUGH + 60 });

describe('an anchor above the last entry, set aside on the export\'s own read time', () => {
  it('reads trusted with no documents, and at best unanchored with the anchor, naming the read time to give', () => {
    expect(verifyAuditExport(fresh(), pin).verdict).toBe('trusted');
    const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(cutAfterOwnRead())] });
    expect(r.valid).toBe(true);
    expect(r.verdict).toBe('unanchored');
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'signed_after_read' });
    expect(r.capped).toEqual([{ reason: 'read_time_not_given', detail: expect.stringMatching(/above the last entry held \(3\).*Give the time the artifact was read as exportDate/) }]);
  });

  it('fails ANCHOR_CHAIN_CUT on the caller\'s read time after the anchor was signed', () => {
    const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(cutAfterOwnRead())], exportDate: iso(JUDGED_THROUGH + 120) });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_CUT', position: 5 });
    expect(r.anchors.judgedThroughIat).toBe(JUDGED_THROUGH + 119);
    expect(r.capped).toEqual([]);
  });

  it('sets it aside, trusted, on the caller\'s read time before the anchor was signed', () => {
    const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(cutAfterOwnRead())], exportDate: iso(JUDGED_THROUGH + 30) });
    expect(r.verdict).toBe('trusted');
    expect(r.anchors.verdicts[0]).toMatchObject({ reason: 'signed_after_read' });
    expect(r.capped).toEqual([]);
  });

  it('caps an anchor above the last entry when no read time is known', () => {
    const exp = fresh();
    delete exp.exportMetadata.exportDate;
    const ev = exp.exportMetadata.checkpointEvidence as Record<string, unknown>;
    delete ev['anchorsJudgedThroughIat'];
    delete ev['evidenceReadAt'];
    const r = verifyAuditExport(exp, { ...pin, anchorDocuments: [doc({ ...cutAfterOwnRead(), iat: JUDGED_THROUGH - 10 })] });
    expect(r.verdict).toBe('unanchored');
    expect(r.anchors.verdicts[0]).toMatchObject({ reason: 'no_read_time' });
    expect(r.capped.map((c) => c.reason)).toEqual(['read_time_not_given']);
  });

  it('judges an anchor at or below the last entry on the export\'s own read time, with no cap', () => {
    const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc({ chainKey: RECORD, position: 2, tip: base.entries[1]!.integrity.payloadHash as string, iat: JUDGED_THROUGH - 10 })] });
    expect(r.verdict).toBe('trusted');
    expect(r.capped).toEqual([]);
  });
});

describe('a read time earlier than what the export holds was signed', () => {
  it('fails EXPORT_READ_TIME_INVALID on a backdated exportMetadata.exportDate', () => {
    const exp = fresh();
    exp.exportMetadata.exportDate = iso(ENTRY_IAT - 1);
    const r = verifyAuditExport(exp, pin);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ code: 'EXPORT_READ_TIME_INVALID', position: 1 });
    expect(r.brokenAt?.detail).toMatch(/exportMetadata\.exportDate .* the entry at position 1 is signed at iat/);
  });

  it('fails a backdated anchorsJudgedThroughIat and evidenceReadAt, and holds a read in the same second', () => {
    const judged = fresh();
    (judged.exportMetadata.checkpointEvidence as Record<string, unknown>)['anchorsJudgedThroughIat'] = ENTRY_IAT - 2;
    expect(verifyAuditExport(judged, pin).brokenAt).toMatchObject({ code: 'EXPORT_READ_TIME_INVALID' });
    const readAt = fresh();
    (readAt.exportMetadata.checkpointEvidence as Record<string, unknown>)['evidenceReadAt'] = iso(ENTRY_IAT - 1);
    expect(verifyAuditExport(readAt, pin).brokenAt).toMatchObject({ code: 'EXPORT_READ_TIME_INVALID' });
    const same = fresh();
    same.exportMetadata.exportDate = iso(ENTRY_IAT);
    expect(verifyAuditExport(same, pin).verdict).toBe('trusted');
  });

  it('throws TypeError naming the entry on a caller\'s read time before it was signed, and on one that is not an instant', () => {
    expect(() => verifyAuditExport(fresh(), { ...pin, exportDate: iso(ENTRY_IAT - 1) })).toThrow(/exportDate .* is earlier than the entry at position 1, signed at iat/);
    expect(() => verifyAuditExport(fresh(), { ...pin, exportDate: 'yesterday' })).toThrow(/exportDate must be an RFC 3339 instant/);
    expect(verifyAuditExport(fresh(), { ...pin, exportDate: iso(ENTRY_IAT) }).verdict).toBe('trusted');
  });
});

describe('acknowledgements the caller gives', () => {
  const cut = (): CheckpointSpec => ({ chainKey: RECORD, position: 5, tip: hex(), iat: JUDGED_THROUGH - 100 });
  const item = (s: CheckpointSpec, signer = key) => acknowledgedRewind(signer, { position: 7, iat: s.iat + 1, coveredFindings: [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }] }, 'another-chain');

  it('fails the cut with none, and accounts for it from a record export, a bare array, or one item', () => {
    const c = cut();
    expect(verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(c)] }).brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_CUT' });
    const ack = item(c);
    const carrier = fresh();
    (carrier.exportMetadata.checkpointEvidence as Record<string, unknown>)['acknowledgedRewinds'] = [ack];
    for (const acknowledgements of [[carrier], [[ack]], [ack]]) {
      const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(c)], acknowledgements });
      expect(r.verdict).toBe('trusted');
      expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT', acknowledgement: { chainPosition: 7, linkChecked: false } });
      expect(r.suppliedAcknowledgements).toMatchObject({ present: 1, verified: 1, linkChecked: false });
    }
  });

  it('fails one signed by a key the export does not publish, covering nothing', () => {
    const c = cut();
    const r = verifyAuditExport(fresh(), { ...pin, anchorDocuments: [doc(c)], acknowledgements: [item(c, makeKey())] });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.detail).toMatch(/^Given acknowledgement 1/);
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT' });
  });

  it('refuses a rewind-state response, which carries no signed entry, and any other shape', () => {
    expect(() => verifyAuditExport(fresh(), { acknowledgements: [{ blocked: false, state: 'clear', openFindings: [], posture: {}, nextSteps: [] }] })).toThrow(/GET \/v1\/admin\/vault\/rewind response, .* carries no signed RESTORE_EPOCH entry/);
    expect(() => verifyAuditExport(fresh(), { acknowledgements: [{ hello: 1 }] })).toThrow(/is not a record export, a bulk export page, or acknowledgedRewinds items/);
    expect(() => verifyAuditExport(fresh(), { acknowledgements: {} as never })).toThrow(/acknowledgements must be an array/);
  });
});
