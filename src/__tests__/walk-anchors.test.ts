import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AnchorDocumentInput } from '../anchors.js';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { verifyBulkExport } from '../bulk-export.js';
import type { BulkExportPage, ExportPageRow } from '../export-pages.js';
import { verifySchemaChainExport } from '../schema-chain-export.js';
import type { VaultCheckpointRow } from '../walk-checkpoints.js';
import {
  anchorDocument,
  checkpointEnvelope,
  exportUnder,
  JUDGED_THROUGH,
  objectKeyOf,
  PLATFORM_OPS,
  acknowledgedRewind,
  pageAcknowledgedRewind,
  restoreEpochEnvelope,
  type CheckpointSpec,
  type Finding,
} from './anchor-fixtures.js';
import { ed25519BulkPage, livePages, queryHashOf } from './bulk-fixtures.js';
import { makeKey } from './key-statements-helpers.js';

/**
 * A bulk walk of one page holding the corpus export's chain (three entries)
 * re-signed under a test key, and optionally a platform-ops chain holding one
 * RESTORE_EPOCH acknowledgement, in the row shape the bulk export serves.
 */
const key = makeKey();
const base = exportUnder(key);
const RECORD = base.exportMetadata.recordId;
const tip = (p: number): string => base.entries[p - 1]?.integrity.payloadHash as string;
const pin = { trustAnchors: [`sha256:${createHash('sha256').update(Buffer.from(key.publicKey, 'base64')).digest('hex')}`] };
/** One second after the latest iat judged, as an RFC 3339 instant. */
const READ_AT = new Date((JUDGED_THROUGH + 1) * 1000).toISOString();
const id = (n: number): string => `01a24000-0000-7000-8000-${n.toString(16).padStart(12, '0')}`;
const sha = (b64: string): string => createHash('sha256').update(Buffer.from(b64, 'base64')).digest('hex');

function recordRows(): ExportPageRow[] {
  return base.entries.map((e, i) => {
    const { integrity, humanReadableLabel: _l, actorDisplayName: _d, actorOwnerType: _t, ...rest } = structuredClone(e) as typeof e & Record<string, unknown>;
    return {
      ...(rest as ExportPageRow),
      id: id(10 + i),
      payloadHash: integrity.payloadHash as string,
      previousHash: integrity.previousHash as string | null,
      coseSign1: integrity.coseSign1 as string,
      signingKeyId: integrity.signingKeyId as string | null,
      coseSign1Decoded: true,
    };
  });
}

function epochRow(position: number, iat: number, covered: Finding[], previous: string | null = null): ExportPageRow {
  const { coseSign1, payload } = restoreEpochEnvelope(key, { position, iat, coveredFindings: covered, previous });
  return {
    id: id(position),
    recordId: PLATFORM_OPS,
    entryType: 'RESTORE_EPOCH',
    payload,
    payloadHash: sha(coseSign1),
    previousHash: previous,
    chainPosition: position,
    coseSign1,
    signingKeyId: key.kid,
    coseSign1Decoded: true,
    createdAt: new Date(iat * 1000 + 120).toISOString(),
  };
}

function page(rows: ExportPageRow[], logged = true): BulkExportPage {
  const shell = ed25519BulkPage();
  return {
    ...shell,
    data: rows,
    exportMetadata: { exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE', signingPublicKey: key.publicKey, signingPublicKeys: { [key.kid]: key.publicKey } },
    ...(logged
      ? { bulkExport: { exportBatchId: id(900), manifestId: id(901), recordCount: 1, queryHash: queryHashOf({ agentId: null, cursor: null, from: null, limit: 100, recordId: null, to: null }) } }
      : { bulkExport: undefined }),
  };
}

const spec = (over: Partial<CheckpointSpec> = {}): CheckpointSpec => ({ chainKey: RECORD, position: 2, tip: tip(2), iat: JUDGED_THROUGH - 100, ...over });
const doc = (s: CheckpointSpec, source = `anchor-${s.position}.json`): AnchorDocumentInput => ({ source, document: anchorDocument(key, s), objectKey: objectKeyOf(s) });
const listedRow = (s: CheckpointSpec): VaultCheckpointRow => {
  const coseSign1 = checkpointEnvelope(key, s);
  return { id: id(500 + s.position), recordId: s.chainKey, chain: 'record', chainPosition: s.position, payloadHash: s.tip, coseSign1, signingKeyId: key.kid, createdAt: new Date(s.iat * 1000 + 50).toISOString() };
};
const listed = (...rows: VaultCheckpointRow[]) => [{ data: rows }];

describe('verifyBulkExport: anchor documents', () => {
  it('agrees with an anchor of a position the walk holds, judged by the walk\'s read time', () => {
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: [doc(spec())], exportDate: READ_AT });
    expect(r.valid).toBe(true);
    expect(r.anchors).toMatchObject({ applicability: 'applied', judgedThroughIat: JUDGED_THROUGH, judgedThroughSource: 'exportDate', counts: { agree: 1, disagree: 0, accounted: 0, notComparable: 0 } });
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'agree', chainKey: RECORD, position: 2 });
    expect(r.chains[0]!.result.anchors.judgedThroughIat).toBe(JUDGED_THROUGH);
  });

  it('fails ANCHOR_CHAIN_CUT on an anchor above the last entry of a whole chain, signed before the read, with no platform-ops chain to account for it', () => {
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32) }))], exportDate: READ_AT });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_CHAIN_CUT', position: 5 });
    expect(r.anchors.acknowledgements).toMatchObject({ source: 'none', items: [] });
    expect(r.anchors.acknowledgements.detail).toMatch(/no platform-ops chain/);
  });

  it('accounts for the cut with a RESTORE_EPOCH acknowledgement on the platform-ops chain the walk holds whole', () => {
    const epoch = epochRow(1, JUDGED_THROUGH - 10, [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }]);
    const r = verifyBulkExport([page([epoch, ...recordRows()])], { anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32) }))], exportDate: READ_AT });
    expect(r.valid).toBe(true);
    expect(r.chains.map((c) => c.chain).sort()).toEqual(['platform-ops', 'record']);
    expect(r.anchors.acknowledgements).toMatchObject({ source: 'platform-ops-chain', items: [{ chainPosition: 1, state: 'verified', iat: JUDGED_THROUGH - 10 }] });
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT', acknowledgement: { chainPosition: 1, linkChecked: true } });
  });

  it('accounts for the cut on an org admin\'s walk from the acknowledgements its own pages carry, each once', () => {
    const cut = doc(spec({ position: 5, tip: 'ab'.repeat(32) }));
    const covered = [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }];
    const item = pageAcknowledgedRewind(key, { position: 1, iat: JUDGED_THROUGH - 10, coveredFindings: covered }, [RECORD]);
    const carrying = page(recordRows());
    carrying.exportMetadata.acknowledgedRewinds = [item];
    const r = verifyBulkExport([carrying], { ...pin, anchorDocuments: [cut], exportDate: READ_AT });
    expect(r.verdict).toBe('trusted');
    expect(r.anchors.acknowledgements).toMatchObject({ source: 'pages', items: [{ chainPosition: 1, state: 'verified' }] });
    expect(r.anchors.acknowledgements.detail).toMatch(/carried on the pages \(exportMetadata\.acknowledgedRewinds\)/);
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT' });
    // The same acknowledgement given as well is counted once.
    const twice = verifyBulkExport([carrying], { ...pin, anchorDocuments: [cut], exportDate: READ_AT, acknowledgements: [[item]] });
    expect(twice.anchors.acknowledgements.items).toHaveLength(1);
    expect(twice.verdict).toBe('trusted');
    // One signed by a key the walk does not publish covers nothing.
    const forged = page(recordRows());
    forged.exportMetadata.acknowledgedRewinds = [pageAcknowledgedRewind(makeKey(), { position: 1, iat: JUDGED_THROUGH - 10, coveredFindings: covered }, [RECORD])];
    const f = verifyBulkExport([forged], { ...pin, anchorDocuments: [cut], exportDate: READ_AT });
    expect(f.verdict).toBe('failed');
    expect(f.findings.map((x) => x.code)).toContain('CHAIN_SIGNATURE_MISSING_KEY');
    expect(f.anchors.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT' });
  });

  it('fails a page acknowledgement whose unsigned coveredRanges are not its signed coveredFindings for the page\'s chains, as a record export does', () => {
    const cut = doc(spec({ position: 5, tip: 'ab'.repeat(32) }));
    const covered = [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }, { recordId: '7b0c1d9e-1111-4222-8333-944455556666', lo: 1, hi: 2, finding: 'rewound' }];
    const item = pageAcknowledgedRewind(key, { position: 1, iat: JUDGED_THROUGH - 10, coveredFindings: covered }, [RECORD]);
    // The signed list names another chain too; the page carries only its own chain's range.
    expect(item.coveredRanges).toEqual([{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }]);
    const widened = page(recordRows());
    widened.exportMetadata.acknowledgedRewinds = [{ ...item, coveredRanges: [{ recordId: RECORD, lo: 0, hi: 1000, finding: 'rewound' }] as never }];
    const r = verifyBulkExport([widened], { ...pin, anchorDocuments: [cut], exportDate: READ_AT });
    expect(r.verdict).toBe('failed');
    expect(r.findings).toEqual([expect.objectContaining({ code: 'REWIND_ACKNOWLEDGEMENT_INVALID', page: 1 })]);
    expect(r.findings[0]!.detail).toMatch(/^Page 1 exportMetadata\.acknowledgedRewinds\[0\] \(RESTORE_EPOCH [0-9a-f-]{36}\): the unsigned coveredRanges \[.*\] are not the signed coveredFindings for the chains the page holds \[.*\]\. It covers nothing\.$/);
    // It covers nothing, so the cut reads as one.
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT' });
    // The genuine copy reads trusted.
    const genuine = page(recordRows());
    genuine.exportMetadata.acknowledgedRewinds = [item];
    expect(verifyBulkExport([genuine], { ...pin, anchorDocuments: [cut], exportDate: READ_AT }).verdict).toBe('trusted');
  });

  it('accounts for the cut on an org admin\'s walk with acknowledgements given from a platform walk\'s pages or as items', () => {
    const cut = doc(spec({ position: 5, tip: 'ab'.repeat(32) }));
    const covered = [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }];
    const without = verifyBulkExport([page(recordRows())], { ...pin, anchorDocuments: [cut], exportDate: READ_AT });
    expect(without.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_CHAIN_CUT' });
    expect(without.anchors.acknowledgements.detail).toMatch(/no platform-ops chain/);
    const platformPage = page([epochRow(1, JUDGED_THROUGH - 10, covered)]);
    const item = acknowledgedRewind(key, { position: 1, iat: JUDGED_THROUGH - 10, coveredFindings: covered }, RECORD);
    for (const acknowledgements of [[platformPage], [[item]]]) {
      const r = verifyBulkExport([page(recordRows())], { ...pin, anchorDocuments: [cut], exportDate: READ_AT, acknowledgements });
      expect(r.verdict).toBe('trusted');
      expect(r.anchors.acknowledgements).toMatchObject({ source: 'given', items: [{ chainPosition: 1, state: 'verified' }] });
      expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT', acknowledgement: { chainPosition: 1, linkChecked: false } });
      expect(r.suppliedAcknowledgements).toMatchObject({ present: 1, verified: 1 });
    }
  });

  it('judges an anchor above the last entry through the caller\'s read time over the page\'s own, which caps it', () => {
    const above = doc(spec({ position: 5, tip: 'ab'.repeat(32), iat: JUDGED_THROUGH + 60 }));
    const p = page(recordRows());
    p.exportMetadata.exportDate = READ_AT;
    const own = verifyBulkExport([p], { ...pin, anchorDocuments: [above] });
    expect(own.valid).toBe(true);
    expect(own.verdict).toBe('unanchored');
    expect(own.capped.map((c) => c.reason)).toEqual(['read_time_not_given']);
    const caller = verifyBulkExport([p], { ...pin, anchorDocuments: [above], exportDate: new Date((JUDGED_THROUGH + 120) * 1000).toISOString() });
    expect(caller.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_CHAIN_CUT', position: 5 });
    expect(caller.anchors.judgedThroughSource).toBe('exportDate');
    expect(() => verifyBulkExport([p], { exportDate: new Date((JUDGED_THROUGH - 100) * 1000).toISOString() })).toThrow(/is earlier than entry .* \(position 1 of record/);
  });

  it('takes no acknowledgement from a platform-ops chain the walk holds in part', () => {
    const epoch = epochRow(2, JUDGED_THROUGH - 10, [{ recordId: RECORD, lo: 3, hi: 5, finding: 'rewound' }], 'cd'.repeat(32));
    const r = verifyBulkExport([page([epoch, ...recordRows()])], { anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32) }))], exportDate: READ_AT });
    expect(r.anchors.acknowledgements.source).toBe('none');
    expect(r.anchors.acknowledgements.detail).toMatch(/in part \(positions 2 to 2\)/);
    expect(r.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_CHAIN_CUT' });
  });

  it('follows the dump rule without a read time: at or below the last entry judged, above it listed', () => {
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: [doc(spec()), doc(spec({ position: 5, tip: 'ab'.repeat(32) }))] });
    expect(r.valid).toBe(true);
    expect(r.anchors).toMatchObject({ judgedThroughIat: null, judgedThroughSource: null, counts: { agree: 1, notComparable: 1 } });
    expect(r.anchors.verdicts.find((v) => v.position === 5)).toMatchObject({ kind: 'not_comparable', reason: 'no_read_time' });
  });

  it('lists an anchor signed after the read time and does not judge it', () => {
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32), iat: JUDGED_THROUGH + 30 }))], exportDate: READ_AT });
    expect(r.valid).toBe(true);
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'signed_after_read' });
  });

  it('judges a chain held in part only at the positions it holds', () => {
    // No logged read and no cursor: a to bound is not ruled out, so the chain's tip is not established.
    const r = verifyBulkExport([page(recordRows(), false)], { anchorDocuments: [doc(spec()), doc(spec({ position: 5, tip: 'ab'.repeat(32) }))], exportDate: READ_AT });
    expect(r.chains[0]!.extent).toBe('slice');
    expect(r.valid).toBe(true);
    const above = r.anchors.verdicts.find((v) => v.position === 5);
    expect(above).toMatchObject({ kind: 'not_comparable', reason: 'chain_held_in_part' });
    expect(above?.detail).toMatch(/outside the run of the chain this artifact holds \(1 to 3\): The pages do not establish the query/);
    expect(r.anchors.verdicts.find((v) => v.position === 2)).toMatchObject({ kind: 'agree' });
  });

  it('still fails a fork outside the run the walk holds', () => {
    const r = verifyBulkExport([page(recordRows(), false)], {
      anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32) }), 'a.json'), doc(spec({ position: 5, tip: 'cd'.repeat(32) }), 'b.json')],
      exportDate: READ_AT,
    });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ code: 'ANCHOR_FORK', position: 5 });
  });

  it('reads chain_not_held for a document of a chain the walk does not hold, and lists one that names no chain', () => {
    const other = '7b0c1d9e-1111-4222-8333-944455556666';
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: [doc(spec({ chainKey: other })), { source: 'junk.json', document: { hello: 1 } }] });
    expect(r.valid).toBe(true);
    // An org admin's walk with no listing cannot say whether it serves that chain.
    expect(r.chainSet).toMatchObject({ state: 'undecided' });
    expect(r.capped.map((c) => c.reason)).toContain('chain_set_undecided');
    expect(r.anchors.verdicts).toEqual(expect.arrayContaining([
      expect.objectContaining({ chainKey: other, kind: 'not_comparable', reason: 'chain_not_held' }),
      expect.objectContaining({ chainKey: null, kind: 'not_comparable', reason: 'not_an_anchor_document' }),
    ]));
    expect(r.anchors.applicability).toBe('not_checked');
  });

  it('is skipped with no documents', () => {
    const r = verifyBulkExport([page(recordRows())]);
    expect(r.anchors).toMatchObject({ applicability: 'skipped_no_input', verdicts: [] });
  });

  it('judges through the page\'s own read time when no exportDate is given, less one second', () => {
    const read = page(recordRows());
    // A fraction of a second past READ_AT: the whole second, less one, is judged.
    read.exportMetadata.exportDate = new Date((JUDGED_THROUGH + 1) * 1000 + 999).toISOString();
    const cut = doc(spec({ position: 5, tip: 'ab'.repeat(32) }));
    const r = verifyBulkExport([read], { anchorDocuments: [cut] });
    expect(r.anchors).toMatchObject({ judgedThroughIat: JUDGED_THROUGH, judgedThroughSource: 'pages' });
    expect(r.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_CHAIN_CUT', position: 5 });
    // An anchor signed in the second the page was read is listed and not judged.
    const late = verifyBulkExport([read], { anchorDocuments: [doc(spec({ position: 5, tip: 'ab'.repeat(32), iat: JUDGED_THROUGH + 1 }))] });
    expect(late.valid).toBe(true);
    expect(late.anchors.verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'signed_after_read' });
  });

  it('reports a fork before a cut, in whatever order the documents are given', () => {
    // The cut at position 5 is given first; the two documents of position 2 fork.
    const documents = [doc(spec({ position: 5, tip: 'ab'.repeat(32) }), 'cut.json'), doc(spec(), 'a.json'), doc(spec({ tip: 'cd'.repeat(32) }), 'b.json')];
    const r = verifyBulkExport([page(recordRows())], { anchorDocuments: documents, exportDate: READ_AT });
    expect(r.brokenAt).toMatchObject({ chainKey: RECORD, code: 'ANCHOR_FORK', position: 2 });
    expect(r.chains[0]!.result.brokenAt).toMatchObject({ code: 'ANCHOR_FORK', position: 2 });
    expect(r.anchors.verdicts.find((v) => v.source === 'cut.json')).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT' });
    const reversed = verifyBulkExport([page(recordRows())], { anchorDocuments: [...documents].reverse(), exportDate: READ_AT });
    expect(reversed.brokenAt).toMatchObject({ code: 'ANCHOR_FORK', position: 2 });
  });

  it('refuses a malformed anchorDocuments option and still refuses complianceRecords', () => {
    expect(() => verifyBulkExport([page(recordRows())], { anchorDocuments: {} as never })).toThrow(/anchorDocuments must be an array/);
    expect(() => verifyBulkExport([page(recordRows())], { complianceRecords: [] } as never)).toThrow(TypeError);
  });
});

describe('verifyBulkExport: listed signed checkpoints', () => {
  it('holds a chain to its last position by a signed checkpoint there', () => {
    const r = verifyBulkExport([page(recordRows())], { checkpoints: listed(listedRow(spec({ position: 3, tip: tip(3) }))), ...pin });
    expect(r.verdict).toBe('trusted');
    expect(r.chains[0]!.heldTo).toMatchObject({ position: 3, by: 'signed_checkpoint', checkpoint: { position: 3 } });
    expect(r.chains[0]!.heldTo.detail).toMatch(/whole through position 3/);
  });

  it('holds a chain by page content above a checkpoint below its last position', () => {
    const r = verifyBulkExport([page(recordRows())], { checkpoints: listed(listedRow(spec())), ...pin });
    expect(r.chains[0]!.heldTo).toMatchObject({ position: 3, by: 'page_content', checkpoint: { position: 2 } });
    expect(r.chains[0]!.heldTo.checkpoints[0]).toMatchObject({ outcome: 'agrees', position: 2 });
  });

  it('reads a chain whose tip the walk does not establish as whole through a signed checkpoint at its last position', () => {
    const without = verifyBulkExport([page(recordRows(), false)], pin);
    expect(without.chains[0]).toMatchObject({ extent: 'slice', result: { verdict: 'unanchored' } });
    const r = verifyBulkExport([page(recordRows(), false)], { checkpoints: listed(listedRow(spec({ position: 3, tip: tip(3) }))), ...pin });
    expect(r.chains[0]).toMatchObject({ extent: 'whole', heldTo: { by: 'signed_checkpoint', position: 3 } });
    expect(r.chains[0]!.sliceReason).toBeUndefined();
    expect(r.verdict).toBe('trusted');
  });

  it('reads a walk that does not end at a null nextCursor at best unanchored, even with every chain held by a signed checkpoint', () => {
    const p = { ...page(recordRows()), hasMore: true, nextCursor: 'opaque-cursor' };
    const r = verifyBulkExport([p], { checkpoints: listed(listedRow(spec({ position: 3, tip: tip(3) }))), ...pin });
    expect(r.chains[0]).toMatchObject({ extent: 'whole', heldTo: { by: 'signed_checkpoint', position: 3 } });
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.valid).toBe(true);
    expect(r.verdict).toBe('unanchored');
    expect(r.capped.map((c) => c.reason)).toEqual(['walk_not_read_to_end']);
  });

  it('fails CHECKPOINT_HASH_MISMATCH when the entry at the checkpoint\'s position is not the tip it signs', () => {
    const r = verifyBulkExport([page(recordRows())], { checkpoints: listed(listedRow(spec({ tip: 'ab'.repeat(32) }))) });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: RECORD, code: 'CHECKPOINT_HASH_MISMATCH', position: 2 });
    expect(r.chains[0]!.heldTo.checkpoints[0]!.outcome).toBe('disagrees');
  });

  it('fails CHECKPOINT_ROW_MISSING on a checkpoint above a whole chain\'s last entry signed before the read, and lists it without a read time', () => {
    const above = listedRow(spec({ position: 5, tip: 'ab'.repeat(32) }));
    const timed = verifyBulkExport([page(recordRows())], { checkpoints: listed(above), exportDate: READ_AT });
    expect(timed.brokenAt).toMatchObject({ code: 'CHECKPOINT_ROW_MISSING', position: 4 });
    const untimed = verifyBulkExport([page(recordRows())], { checkpoints: listed(above) });
    expect(untimed.valid).toBe(true);
    expect(untimed.chains[0]!.heldTo.checkpoints[0]).toMatchObject({ outcome: 'not_comparable' });
    const partial = verifyBulkExport([page(recordRows(), false)], { checkpoints: listed(above), exportDate: READ_AT });
    expect(partial.valid).toBe(true);
    expect(partial.chains[0]!.heldTo.checkpoints[0]!.detail).toMatch(/holds the chain in part/);
  });

  it('fails a listed checkpoint whose signature does not verify', () => {
    const row = listedRow(spec({ position: 3, tip: tip(3) }));
    const bytes = Buffer.from(row.coseSign1 as string, 'base64');
    bytes[bytes.length - 1] = (bytes.at(-1) as number) ^ 0x01;
    row.coseSign1 = bytes.toString('base64');
    const r = verifyBulkExport([page(recordRows())], { checkpoints: listed(row) });
    expect(r.brokenAt).toMatchObject({ code: 'CHECKPOINT_SIGNATURE_INVALID', position: 3 });
    expect(r.chains[0]!.heldTo.by).toBe('page_content');
  });

  it('fails a chain an org listing names that the walk holds no entry of, signed before the read, and refuses a malformed option', () => {
    const other = '7b0c1d9e-1111-4222-8333-944455556666';
    const cp = listedRow(spec({ chainKey: other }));
    const before = verifyBulkExport([page(recordRows())], pin);
    expect(before.verdict).toBe('trusted');
    expect(before.chainSet).toMatchObject({ state: 'pages_only', missing: [] });
    const r = verifyBulkExport([page(recordRows())], { ...pin, checkpoints: listed(cp), exportDate: READ_AT });
    expect(r.verdict).toBe('failed');
    expect(r.findings).toEqual([expect.objectContaining({ code: 'CHECKPOINT_ROW_MISSING', page: 0 })]);
    expect(r.findings[0]!.detail).toMatch(new RegExp(`holds no entry of chain ${other}, and its query serves it`));
    expect(r.chainSet).toMatchObject({ state: 'held_to_listing', missing: [other], undecided: [] });
    // With no read time the checkpoint may be of entries written after the walk: not anchored, not trusted.
    const untimed = verifyBulkExport([page(recordRows())], { ...pin, checkpoints: listed(cp) });
    expect(untimed.valid).toBe(true);
    expect(untimed.verdict).toBe('unanchored');
    expect(untimed.capped.map((c) => c.reason)).toEqual(['read_time_not_given']);
    // Signed after the caller's read time: outside the walk, and nothing holds the verdict.
    const later = verifyBulkExport([page(recordRows())], { ...pin, checkpoints: listed(listedRow(spec({ chainKey: other, iat: JUDGED_THROUGH + 50 }))), exportDate: READ_AT });
    expect(later.verdict).toBe('trusted');
    // A platform listing on an org admin's walk: the chain may be another org's.
    const platform = verifyBulkExport([page(recordRows())], { ...pin, checkpoints: listed(cp, { ...listedRow(spec({ chainKey: PLATFORM_OPS })), chain: 'admin' }), exportDate: READ_AT });
    expect(platform.valid).toBe(true);
    expect(platform.verdict).toBe('unanchored');
    expect(platform.chainSet.state).toBe('undecided');
    expect(platform.chainSet.undecided.map((u) => u.chainKey)).toContain(other);
    expect(platform.chainSet.outside.map((u) => u.chainKey)).toContain(PLATFORM_OPS);
    expect(platform.capped.map((c) => c.reason)).toContain('chain_set_undecided');
    expect(() => verifyBulkExport([page(recordRows())], { checkpoints: {} as never })).toThrow(/checkpoints must be an array/);
    expect(() => verifyBulkExport([page(recordRows())], { checkpoints: [{}] as never })).toThrow(/checkpoints\[0\] is not/);
  });
});

describe('verifyBulkExport: a filtered walk under a platform key', () => {
  /** A platform key's walk whose cursors carry the query's scope, so the query is established from them. */
  const platformWalk = (scope: Record<string, unknown>): BulkExportPage[] => {
    const cursor = Buffer.from(JSON.stringify({ after_id: id(12), ...scope }), 'utf8').toString('base64url');
    const shell = page(recordRows());
    const { bulkExport: _logged, ...rest } = shell;
    const batch = { exportBatchId: id(900), manifestId: id(901), recordCount: 1, queryHash: 'f'.repeat(64) };
    return [
      { ...rest, bulkExports: [batch], nextCursor: cursor },
      { ...rest, data: [], bulkExports: [batch], nextCursor: null },
    ];
  };

  it.each([
    ['from', { from: '2026-01-01T00:00:00.000Z', to: null, recordId: null, agentId: null }, /reads entries written from 2026-01-01T00:00:00.000Z/],
    ['agentId', { from: null, to: null, recordId: null, agentId: '7b0c1d9e-1111-4222-8333-000000000001' }, /reads entries of agent 7b0c1d9e-1111-4222-8333-000000000001 alone/],
  ])('reads the platform-ops chain it holds no entry of as undecided under a %s filter, as it reads a record chain', (_name, scope, why) => {
    const other = '7b0c1d9e-1111-4222-8333-944455556666';
    const checkpoints = listed(listedRow(spec({ chainKey: other })), { ...listedRow(spec({ chainKey: PLATFORM_OPS })), chain: 'admin' });
    const r = verifyBulkExport(platformWalk(scope), { ...pin, checkpoints, exportDate: READ_AT });
    expect(r.query).toMatchObject({ established: true, source: 'cursor' });
    expect(r.findings.map((f) => f.code)).not.toContain('CHECKPOINT_ROW_MISSING');
    expect(r.valid).toBe(true);
    expect(r.chainSet.state).toBe('undecided');
    expect(r.chainSet.missing).toEqual([]);
    expect(r.chainSet.undecided.map((u) => u.chainKey).sort()).toEqual([PLATFORM_OPS, other].sort());
    for (const u of r.chainSet.undecided) expect(u.reason).toMatch(why);
    expect(r.capped.map((c) => c.reason)).toContain('chain_set_undecided');
  });

  it('still fails the platform-ops chain it holds no entry of when the query reads every chain', () => {
    const checkpoints = listed({ ...listedRow(spec({ chainKey: PLATFORM_OPS })), chain: 'admin' });
    const r = verifyBulkExport(platformWalk({}), { ...pin, checkpoints, exportDate: READ_AT });
    expect(r.findings.map((f) => f.code)).toContain('CHECKPOINT_ROW_MISSING');
    expect(r.chainSet.missing).toEqual([PLATFORM_OPS]);
  });
});

describe('verifySchemaChainExport: anchor documents', () => {
  it('judges by the checkpoint block\'s anchorsJudgedThroughIat on a walk that applies it, and reads another chain\'s document as not held', () => {
    const pages = livePages('schema-json');
    const block = pages[0]!.chainMetadata.checkpointEvidence as Record<string, unknown>;
    const own = verifySchemaChainExport(pages, { anchorDocuments: [doc(spec())] });
    expect(own.anchors).toMatchObject({ judgedThroughIat: block['anchorsJudgedThroughIat'], judgedThroughSource: 'checkpointEvidence' });
    // The caller's read time takes precedence over the block's, which is unsigned.
    const r = verifySchemaChainExport(pages, { anchorDocuments: [doc(spec())], exportDate: '2026-12-04T18:00:00Z' });
    expect(r.anchors).toMatchObject({ judgedThroughIat: Date.parse('2026-12-04T18:00:00Z') / 1000 - 1, judgedThroughSource: 'exportDate' });
    expect(r.anchors.acknowledgements.source).toBe('checkpoint-evidence');
    expect(r.anchors.verdicts[0]).toMatchObject({ chainKey: RECORD, reason: 'chain_not_held' });
    expect(r.chains[0]!.heldTo).toMatchObject({ by: 'page_content', position: 8 });
  });

  it('judges a slice that does not apply the block by the walk\'s read time, with no acknowledgement in reach', () => {
    // The first page alone holds positions 1 to 3, short of the checkpoint the block embeds at 6.
    expect(() => verifySchemaChainExport(livePages('schema-json').slice(0, 1), { exportDate: READ_AT })).toThrow(/exportDate .* is earlier than entry .* \(position 1 of the schema chain\), signed at iat/);
    const r = verifySchemaChainExport(livePages('schema-json').slice(0, 1), { anchorDocuments: [doc(spec())], exportDate: '2026-12-04T18:00:00Z' });
    expect(r.chains[0]!.extent).toBe('slice');
    expect(r.anchors).toMatchObject({ judgedThroughIat: Date.parse('2026-12-04T18:00:00Z') / 1000 - 1, judgedThroughSource: 'exportDate' });
    expect(r.anchors.acknowledgements.source).toBe('none');
  });
});

describe('anchor failure order (SPEC.md): an acknowledgement that does not verify, then a fork, then a cut or a rewrite', () => {
  const CORPUS = join(import.meta.dirname, '..', '..', 'testdata', 'conformance');
  const load = (rel: string): unknown => JSON.parse(readFileSync(join(CORPUS, rel), 'utf8'));
  const PIN = 'sha256:607cffcecf2e74be096f0fa277074e1d63a6cbffa05de53d8ed6d28c6a345fd8';
  // The chain is the vector's own record, so the test holds across corpus cuts.
  const chainOf = (dir: string): string => (load(`${dir}/export.json`) as RecordAuditExportInput).exportMetadata.recordId;
  const anchorDocs = (dirs: string[], chain: string): AnchorDocumentInput[] => dirs.map((d) => ({
    source: `${d}/4.json`,
    document: load(`${d}/vault-anchors/default/${chain}/4.json`),
    objectKey: `vault-anchors/default/${chain}/4.json`,
  }));

  it('reports an acknowledgement that does not verify before the cut it claimed to cover', () => {
    const r = verifyAuditExport(load('anchor/cut-acknowledgement-signature-invalid/export.json') as RecordAuditExportInput, {
      trustAnchors: [PIN],
      anchorDocuments: anchorDocs(['anchor/cut-acknowledgement-signature-invalid/bucket'], chainOf('anchor/cut-acknowledgement-signature-invalid')),
    });
    expect(r.brokenAt).toMatchObject({ code: 'REWIND_ACKNOWLEDGEMENT_INVALID', position: 0 });
    expect(r.anchors.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT', position: 4 });
  });

  it('reads the fork vector\'s first document alone as a rewrite, and both as a fork', () => {
    const chain = chainOf('anchor/fork');
    const exp = (): RecordAuditExportInput => load('anchor/fork/export.json') as RecordAuditExportInput;
    const one = verifyAuditExport(exp(), { trustAnchors: [PIN], anchorDocuments: anchorDocs(['anchor/fork/bucket-a'], chain) });
    expect(one.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_REWRITTEN', position: 4 });
    for (const order of [['anchor/fork/bucket-a', 'anchor/fork/bucket-b'], ['anchor/fork/bucket-b', 'anchor/fork/bucket-a']]) {
      const both = verifyAuditExport(exp(), { trustAnchors: [PIN], anchorDocuments: anchorDocs(order, chain) });
      expect(both.brokenAt).toMatchObject({ code: 'ANCHOR_FORK', position: 4 });
    }
  });
});
