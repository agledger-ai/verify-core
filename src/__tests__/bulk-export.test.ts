import { describe, expect, it } from 'vitest';
import { verifyAuditExport, type RecordAuditExportInput } from '../audit-export.js';
import { verifyBulkExport } from '../bulk-export.js';
import type { BulkExportPage } from '../export-pages.js';
import { bulkCursor, livePages, liveKeys, livePin, rehash, rowsOf } from './bulk-fixtures.js';
import { makeKey } from './key-statements-helpers.js';

const pin = livePin();
const walk = (): BulkExportPage[] => livePages('bulk-json');
const pinned = { trustAnchors: [pin] };
const NO_CURSOR = 'No page states the cursor it was requested with (exportMetadata.cursor, from Server 4.0.0), so a page missing between two given pages is seen only where a chain shows it.';

/** The chain a test edits: the first record, seven unbatched entries on page 1. */
const FIRST = '01a23f96-8044-7374-9ac5-7fa03a4ba4f1';
/** A record whose chain runs from page 1 onto page 2. */
const SPLIT = '01a23f9d-8297-73df-be36-b6fb44326d9a';
/** The record created with an asserted on_behalf_of (metadata.actContext). */
const ASSERTED = '01a24216-dc97-7147-8303-787463806990';

const rowAt = (pages: BulkExportPage[], recordId: string, position: number) => {
  const found = rowsOf(pages).find((r) => r.row.recordId === recordId && r.row.chainPosition === position);
  if (found === undefined) throw new Error(`fixture: no row ${recordId}@${position}`);
  return found;
};
const chainOf = (r: ReturnType<typeof verifyBulkExport>, key: string) => {
  const c = r.chains.find((x) => x.chainKey === key);
  if (c === undefined) throw new Error(`no chain ${key}`);
  return c;
};

describe('verifyBulkExport: a whole walk', () => {
  it('reads trusted under the vault key\'s pin, every chain whole', () => {
    const r = verifyBulkExport(walk(), pinned);
    expect(r.kind).toBe('bulk');
    expect(r.verdict).toBe('trusted');
    expect(r.valid).toBe(true);
    expect(r.empty).toBe(false);
    expect(r.walk).toEqual({ pages: 8, entries: 69, endsAtNullCursor: true, incomplete: [], notes: [NO_CURSOR], order: [0, 1, 2, 3, 4, 5, 6, 7], cursors: 'none' });
    expect(r.chainSet.state).toBe('pages_only');
    expect(r.capped).toEqual([]);
    expect(r.totalEntries).toBe(69);
    expect(r.verifiedEntries).toBe(69);
    expect(r.chains).toHaveLength(26);
    expect(r.chains.every((c) => c.extent === 'whole' && c.result.verdict === 'trusted' && c.chain === 'record')).toBe(true);
    expect(r.findings).toEqual([]);
    expect(r.keyTrust?.status).toBe('walked');
    expect(r.serverStatement.hashChainValid).toEqual(Array(8).fill(true));
    expect(r.unsignedProjectionFields).toEqual(['actorDisplayName', 'actorOwnerType', 'humanReadableLabel']);
  });

  it('reads unanchored with no pin', () => {
    const r = verifyBulkExport(walk());
    expect(r.verdict).toBe('unanchored');
    expect(r.valid).toBe(true);
  });

  it('reads trusted when the published keys are supplied beside the pin', () => {
    expect(verifyBulkExport(walk(), { ...pinned, publicKeys: liveKeys(), requireSuppliedKeys: true }).verdict).toBe('trusted');
  });

  it('holds a chain the walk carries across two pages as one chain', () => {
    const pages = walk();
    expect(new Set(rowsOf(pages).filter((r) => r.row.recordId === SPLIT).map((r) => r.page))).toEqual(new Set([0, 1]));
    const c = chainOf(verifyBulkExport(pages, pinned), SPLIT);
    expect(c).toMatchObject({ extent: 'whole', firstPosition: 1, lastPosition: 5 });
    expect(c.result.verdict).toBe('trusted');
  });

  it('reads the same walk the same from its NDJSON pages, separately or as one text', () => {
    const json = verifyBulkExport(walk(), pinned);
    const nd = livePages('bulk-ndjson');
    // The Server ends a page's last line with no newline: pages joined into
    // one text are joined with one.
    expect(nd[0]!.endsWith('\n')).toBe(false);
    for (const input of [nd, nd.join('\n')]) {
      const r = verifyBulkExport(input, pinned);
      expect(r.verdict).toBe('trusted');
      expect(r.walk).toMatchObject({ pages: 2, entries: 69, endsAtNullCursor: true });
      expect(r.chains.map((c) => [c.chainKey, c.extent, c.result.verdict])).toEqual(json.chains.map((c) => [c.chainKey, c.extent, c.result.verdict]));
    }
  });

  it('reads a single page as a walk of one', () => {
    const last = walk().at(-1)!;
    const r = verifyBulkExport(last, pinned);
    expect(r.walk.pages).toBe(1);
    expect(r.walk.endsAtNullCursor).toBe(true);
  });
});

describe('verifyBulkExport: chains the walk holds part of', () => {
  it('reads a walk that stops on a page with a nextCursor as incomplete, every chain a slice', () => {
    const r = verifyBulkExport(walk().slice(0, 1), pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete).toEqual(['The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk.']);
    expect(r.chains.every((c) => c.extent === 'slice')).toBe(true);
    expect(r.verdict).toBe('unanchored');
    expect(chainOf(r, FIRST)).toMatchObject({ extent: 'slice', firstPosition: 1, lastPosition: 7 });
    expect(chainOf(r, FIRST).result.verdict).toBe('unanchored');
    expect(chainOf(r, FIRST).sliceReason).toBe('The walk does not end at a null nextCursor, or shows a page missing (see walk.incomplete), so the chain\'s tip is not established.');
  });

  it('reads a held-back last page as incomplete, naming the wait', () => {
    const pages = walk();
    const last = pages.at(-1)!;
    const lastId = last.data.at(-1)!.id!;
    Object.assign(last, { hasMore: true, heldBack: true, retryAfterSeconds: 2, nextCursor: bulkCursor(lastId, { _org: '01a23f95-ffb9-7fd5-99db-01662f3642a7', agentId: '01a23f96-542a-7f2e-b7cc-dbb31732ca15' }) });
    const r = verifyBulkExport(pages, pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete[0]).toMatch(/^The last page was held back: .* after 2 seconds/);
    expect(r.verdict).toBe('unanchored');
  });

  it('reads a page that states hasMore with no cursor as incomplete', () => {
    const pages = walk();
    pages.at(-1)!.hasMore = true;
    const r = verifyBulkExport(pages, pinned);
    expect(r.walk.incomplete.some((s) => s.startsWith('Page 8 states hasMore true with nextCursor null'))).toBe(true);
    expect(r.verdict).toBe('unanchored');
  });

  it('reads a from-filtered walk: the chain that starts above position 1 is a slice, the rest whole', () => {
    const r = verifyBulkExport(livePages('bulk-from'), pinned);
    expect(r.walk.endsAtNullCursor).toBe(true);
    const slices = r.chains.filter((c) => c.extent === 'slice');
    expect(slices).toHaveLength(1);
    expect(slices[0]).toMatchObject({ chainKey: SPLIT, firstPosition: 2, lastPosition: 5 });
    expect(slices[0]!.sliceReason).toBe('The walk holds positions 2 to 5 of this chain; position 1 is not in it (a from filter, or a walk begun past its first page).');
    expect(slices[0]!.result.verdict).toBe('unanchored');
    expect(slices[0]!.result.valid).toBe(true);
    expect(r.chains.filter((c) => c.extent === 'whole').every((c) => c.result.verdict === 'trusted')).toBe(true);
    expect(r.verdict).toBe('unanchored');
  });

  it('fails a from-filtered slice whose first entry is edited, by the link to the entry after it', () => {
    const pages = livePages('bulk-from');
    const { row } = rowAt(pages, SPLIT, 2);
    row.payloadHash = 'ab'.repeat(32);
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: SPLIT, position: 2 });
  });

  it('fails a slice whose first entry names no entry before it CHAIN_LINK_BROKEN', () => {
    const pages = livePages('bulk-from');
    rowAt(pages, SPLIT, 2).row.previousHash = null;
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: SPLIT, position: 2, code: 'CHAIN_LINK_BROKEN' });
  });

  it('reads a to-filtered walk as slices: the cursors carry the bound', () => {
    const r = verifyBulkExport(livePages('bulk-to'), pinned);
    expect(r.walk.endsAtNullCursor).toBe(true);
    expect(r.chains.every((c) => c.extent === 'slice')).toBe(true);
    expect(r.chains[0]!.sliceReason).toBe('The query reads entries written up to 2026-12-04T06:09:29.200Z (its to filter), so the chain\'s tip is not established.');
    expect(r.query).toMatchObject({ established: true, source: 'query_hash', filter: { to: '2026-12-04T06:09:29.200Z', from: null, limit: 20 } });
    expect(r.verdict).toBe('unanchored');
  });

  it('names the query a walk was served under from the pages\' queryHash', () => {
    const r = verifyBulkExport(walk(), pinned);
    expect(r.query).toMatchObject({ established: true, source: 'query_hash', filter: { from: null, to: null, recordId: null, agentId: '01a23f96-542a-7f2e-b7cc-dbb31732ca15', limit: 9 } });
    expect(r.chains.every((c) => c.heldTo.by === 'page_content' && c.heldTo.position === c.lastPosition)).toBe(true);
  });

  it('reads a page with no cursor whose queryHash names no filter without a time bound as slices: a to bound is not ruled out', () => {
    // The last page of the to-filtered walk, on its own: it was served under a to bound and carries no cursor.
    const r = verifyBulkExport(livePages('bulk-to').slice(-1), pinned);
    expect(r.walk.endsAtNullCursor).toBe(true);
    expect(r.query).toMatchObject({ established: false, source: null, filter: null });
    expect(r.chains.every((c) => c.extent === 'slice' && (c.sliceReason ?? '').includes('do not establish the query'))).toBe(true);
    expect(r.verdict).toBe('unanchored');
  });

  it('reads a page with no logged read and no cursor as slices', () => {
    const page = walk().at(-1)!;
    delete page.bulkExport;
    const r = verifyBulkExport([page], pinned);
    expect(r.query.established).toBe(false);
    expect(r.chains.every((c) => c.extent === 'slice')).toBe(true);
  });

  it('reads a walk begun past its first page: chains it holds from position 1 are whole', () => {
    const pages = walk();
    const onSecond = rowsOf(pages).filter((r) => r.row.recordId === SPLIT && r.page === 1).map((r) => r.row.chainPosition as number);
    const r = verifyBulkExport(pages.slice(1), pinned);
    expect(chainOf(r, SPLIT)).toMatchObject({ extent: 'slice', firstPosition: Math.min(...onSecond), lastPosition: 5 });
    expect(chainOf(r, SPLIT).result.verdict).toBe('unanchored');
    expect(chainOf(r, '01a23f9d-9eb1-7351-95c1-d4a95132ca82').extent).toBe('whole');
    expect(r.verdict).toBe('unanchored');
    // The chain that starts above position 1 shows the first page missing.
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete.join(' ')).toMatch(new RegExp(`Chain ${SPLIT} starts at position \\d+ on a walk with no from bound`));
    expect(r.capped.map((c) => c.reason)).toContain('walk_not_read_to_end');
  });

  it('fails a missing position inside a chain CHAIN_POSITION_GAP', () => {
    const pages = walk();
    const { page } = rowAt(pages, FIRST, 4);
    pages[page]!.data = pages[page]!.data.filter((x) => !(x.recordId === FIRST && x.chainPosition === 4));
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: FIRST, code: 'CHAIN_POSITION_GAP' });
  });

  it('puts pages given out of order in walk order, and reads them as the walk', () => {
    const pages = walk();
    const ordered = verifyBulkExport(pages, pinned);
    const shuffled = [pages[3]!, pages[7]!, pages[0]!, pages[5]!, pages[2]!, pages[6]!, pages[1]!, pages[4]!];
    const r = verifyBulkExport(shuffled, pinned);
    expect(r.walk.order).toEqual([2, 6, 4, 0, 7, 3, 5, 1]);
    expect(r.walk.endsAtNullCursor).toBe(true);
    expect(r.verdict).toBe('trusted');
    expect(r.chains.map((c) => [c.chainKey, c.extent, c.result.verdict])).toEqual(ordered.chains.map((c) => [c.chainKey, c.extent, c.result.verdict]));
  });

  it('reads rows out of entry-id order inside a page as not one walk', () => {
    const pages = walk();
    pages[2]!.data.reverse();
    const r = verifyBulkExport(pages, pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete.some((s) => /not in the order the Server serves them/.test(s))).toBe(true);
    expect(r.verdict).not.toBe('trusted');
  });

  it('reads a page given twice as an overlap, not a conflict', () => {
    const pages = walk();
    const r = verifyBulkExport([pages[0]!, ...pages], pinned);
    expect(r.findings).toEqual([]);
    expect(r.walk.incomplete.some((s) => /the pages overlap/.test(s))).toBe(true);
  });

  it('reads pages of two different queries as not one walk', () => {
    const pages = walk();
    const other = livePages('bulk-to')[0]!;
    const r = verifyBulkExport([pages[0]!, other], pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
  });
});

describe('verifyBulkExport: tampering', () => {
  it('fails an edited payloadHash', () => {
    const pages = walk();
    rowAt(pages, FIRST, 3).row.payloadHash = '00'.repeat(32);
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toMatchObject({ chainKey: FIRST, position: 3, code: 'CHAIN_HASH_MISMATCH' });
    expect(chainOf(r, SPLIT).result.verdict).toBe('trusted');
  });

  it('fails a signature edited with the hash and the link recomputed', () => {
    const pages = walk();
    const { row } = rowAt(pages, FIRST, 2);
    const bytes = Buffer.from(row.coseSign1!, 'base64');
    bytes.writeUInt8(bytes.readUInt8(bytes.length - 10) ^ 0x01, bytes.length - 10);
    row.coseSign1 = bytes.toString('base64');
    rehash(pages, row);
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: FIRST, position: 2, code: 'CHAIN_SIGNATURE_INVALID' });
  });

  it('fails an edited readable payload', () => {
    const pages = walk();
    (rowAt(pages, FIRST, 1).row.payload as Record<string, unknown>)['category'] = 'edited';
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: FIRST, position: 1 });
  });

  it('holds the on_behalf_of the row carries to the one the entry signs', () => {
    const genuine = verifyBulkExport(walk(), pinned);
    expect(chainOf(genuine, ASSERTED).result.verdict).toBe('trusted');
    for (const edit of [
      (obo: Record<string, unknown>) => { obo['sub'] = 'user:mallory@example.com'; },
      (obo: Record<string, unknown>) => { obo['validated'] = true; },
    ]) {
      const pages = walk();
      const payload = rowAt(pages, ASSERTED, 1).row.payload as Record<string, unknown>;
      edit(payload['on_behalf_of'] as Record<string, unknown>);
      const r = verifyBulkExport(pages, pinned);
      expect(r.verdict).toBe('failed');
      expect(r.brokenAt).toMatchObject({ chainKey: ASSERTED, position: 1 });
    }
    const pages = walk();
    delete (rowAt(pages, ASSERTED, 1).row.payload as Record<string, unknown>)['on_behalf_of'];
    expect(verifyBulkExport(pages, pinned).brokenAt).toMatchObject({ chainKey: ASSERTED, position: 1 });
  });

  it('fails a row filed under another record', () => {
    const pages = walk();
    rowAt(pages, FIRST, 7).row.recordId = SPLIT;
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
  });

  it('fails a vault key that differs between pages EXPORT_PAGE_CONFLICT', () => {
    const pages = walk();
    const kid = Object.keys(pages[0]!.exportMetadata.signingPublicKeys!)[0]!;
    pages[3]!.exportMetadata.signingPublicKeys![kid] = makeKey('ML-DSA-87').publicKey;
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.findings).toEqual([expect.objectContaining({ code: 'EXPORT_PAGE_CONFLICT', page: 4 })]);
    expect(r.brokenAt).toMatchObject({ chainKey: null, code: 'EXPORT_PAGE_CONFLICT' });
  });

  it('fails a key statement or batch head that differs between pages EXPORT_PAGE_CONFLICT', () => {
    const pages = walk();
    const [kid, list] = Object.entries(pages[0]!.exportMetadata.signingKeyStatements!)[0]!;
    pages[5]!.exportMetadata.signingKeyStatements![kid] = list.map((s) => ({ ...s, createdAt: '2026-12-04T00:00:00.000Z' }));
    expect(verifyBulkExport(pages, pinned).findings.map((f) => [f.code, f.page])).toEqual([['EXPORT_PAGE_CONFLICT', 6]]);

    const again = walk();
    const withHeads = again.map((p, i) => [p, i] as const).filter(([p]) => (p.exportMetadata.batchHeads ?? []).length > 0);
    const head = withHeads[0]![0].exportMetadata.batchHeads![0]!;
    const copyPage = withHeads.find(([p]) => p !== withHeads[0]![0])!;
    copyPage[0].exportMetadata.batchHeads!.push({ ...head, createdAt: '2026-12-04T00:00:00.000Z' });
    const r = verifyBulkExport(again, pinned);
    expect(r.findings.map((f) => [f.code, f.page])).toEqual([['EXPORT_PAGE_CONFLICT', copyPage[1] + 1]]);
  });

  it('fails one entry id carrying two different rows EXPORT_PAGE_CONFLICT', () => {
    const pages = walk();
    const twin = structuredClone(pages[0]!.data[0]!);
    twin.actorId = '00000000-0000-4000-8000-000000000000';
    pages[1]!.data.unshift(twin);
    const r = verifyBulkExport(pages, pinned);
    expect(r.findings[0]).toMatchObject({ code: 'EXPORT_PAGE_CONFLICT', page: 2 });
  });
});

describe('verifyBulkExport: batched entries and the read time', () => {
  /** The newest three records, written moments before the walk: served before their batch head was written. */
  const NEWEST = ['01a24216-dc97-7147-8303-787463806990', '01a24216-dd6d-7b6d-92ab-f8407afe2e86', '01a24216-ddd1-761a-91c4-af9cd2723bde'];
  const pending = (): BulkExportPage[] => {
    const pages = walk();
    for (const id of NEWEST) delete rowAt(pages, id, 1).row.batch;
    return pages;
  };

  it('verifies every batched entry that carries its inclusion proof', () => {
    const pages = walk();
    expect(rowsOf(pages).filter((r) => r.row.batch !== undefined).length).toBeGreaterThan(40);
    const r = verifyBulkExport(pages, pinned);
    expect(r.verdict).toBe('trusted');
    // The live pages predate exportMetadata.exportDate: nothing dates them.
    expect(r.readTime).toMatchObject({ exportDate: null, source: null, undated: [], detail: null });
    expect(r.readTime.chains).toHaveLength(26);
    expect(r.readTime.chains.every((c) => c.exportDate === null && c.source === null)).toBe(true);
  });

  it('with no read time, fails each proofless entry BATCH_UNATTESTED and names what resolves it', () => {
    const r = verifyBulkExport(pending(), pinned);
    expect(r.verdict).toBe('failed');
    expect(r.readTime.undated).toEqual(NEWEST.map((chainKey) => ({ chainKey, position: 1 })));
    expect(r.readTime.detail).toBe('3 batched entries carry no inclusion proof on a page that states no read time (exportMetadata.exportDate, which a Server from 4.0.0 writes on every page), and none was given, so each fails BATCH_UNATTESTED, as on an export that states no read time. Give the time the last page was read as exportDate: an entry written within 300 seconds before it is read as waiting for its batch head, and one written earlier still fails.');
    expect(chainOf(r, NEWEST[0]!).result.entries[0]?.code).toBe('BATCH_UNATTESTED');
  });

  it('with a read time inside the grace, reads them as waiting for their batch head', () => {
    const r = verifyBulkExport(pending(), { ...pinned, exportDate: '2026-12-04T17:26:00Z' });
    expect(r.valid).toBe(true);
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:26:00Z', source: 'option', undated: [], detail: null });
    expect(r.readTime.chains.every((c) => c.exportDate === '2026-12-04T17:26:00Z' && c.source === 'option')).toBe(true);
    for (const id of NEWEST) {
      // A chain whose only entry still waits for its batch head holds no
      // signature that verified, so it reads unanchored, as on a record export.
      expect(chainOf(r, id).result.entries).toEqual([{ position: 1, valid: true, signature: 'pending' }]);
      expect(chainOf(r, id).result.verdict).toBe('unanchored');
    }
    expect(r.chains.filter((c) => !NEWEST.includes(c.chainKey)).every((c) => c.result.verdict === 'trusted')).toBe(true);
    expect(r.verdict).toBe('unanchored');
  });

  it('with a read time past the grace, still fails them', () => {
    const r = verifyBulkExport(pending(), { ...pinned, exportDate: '2026-12-04T18:00:00Z' });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('BATCH_UNATTESTED');
    expect(r.readTime.undated).toEqual([]);
  });

  it('refuses a read time that is not RFC 3339', () => {
    expect(() => verifyBulkExport(walk(), { exportDate: '2026-12-04' })).toThrow(TypeError);
  });
});

describe('verifyBulkExport: each page\'s own read time', () => {
  /** The pages with `exportMetadata.exportDate` set, one instant per page. */
  const dated = (pages: BulkExportPage[], at: (page: number) => string | undefined): BulkExportPage[] => {
    pages.forEach((p, i) => {
      const t = at(i);
      if (t === undefined) delete p.exportMetadata.exportDate;
      else p.exportMetadata.exportDate = t;
    });
    return pages;
  };
  const NEWEST = ['01a24216-dc97-7147-8303-787463806990', '01a24216-dd6d-7b6d-92ab-f8407afe2e86', '01a24216-ddd1-761a-91c4-af9cd2723bde'];
  /** The last row of page 7 (written 06:10:38.630Z), served without its proof. */
  const earlyPending = (): { pages: BulkExportPage[]; row: { recordId: string; position: number } } => {
    const pages = walk();
    const row = pages[6]!.data.at(-1)!;
    expect(row.batch).toBeDefined();
    delete row.batch;
    return { pages, row: { recordId: row.recordId as string, position: row.chainPosition as number } };
  };

  it('judges a row served without a proof against the read time of the page it is on, with nothing passed', () => {
    const { pages, row } = earlyPending();
    // Page 7 read at 06:12, inside the row's grace; page 8 read at 17:26, long after it.
    const r = verifyBulkExport(dated(pages, (i) => (i === 7 ? '2026-12-04T17:26:00Z' : '2026-12-04T06:12:00Z')), pinned);
    expect(r.valid).toBe(true);
    expect(chainOf(r, row.recordId).result.entries.find((e) => e.position === row.position)).toMatchObject({ valid: true, signature: 'pending' });
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:26:00Z', source: 'pages', undated: [], detail: null });
    // A chain reports the latest read time of the pages its rows are on: the
    // row's chain runs onto page 8, the first record's chain is on page 1 alone.
    expect(r.readTime.chains.find((c) => c.chainKey === row.recordId)).toEqual({ chainKey: row.recordId, exportDate: '2026-12-04T17:26:00Z', source: 'pages' });
    expect(r.readTime.chains.find((c) => c.chainKey === FIRST)).toEqual({ chainKey: FIRST, exportDate: '2026-12-04T06:12:00Z', source: 'pages' });
  });

  it('fails the same row when its own page was read past the grace, whatever later pages say', () => {
    const { pages, row } = earlyPending();
    const r = verifyBulkExport(dated(pages, (i) => (i === 7 ? '2026-12-04T06:12:00Z' : '2026-12-04T17:26:00Z')), pinned);
    expect(r.verdict).toBe('failed');
    expect(chainOf(r, row.recordId).result.brokenAt).toMatchObject({ position: row.position, code: 'BATCH_UNATTESTED' });
    // Page 8 states a read time before its own entries were signed.
    expect(r.findings).toEqual([expect.objectContaining({ code: 'EXPORT_READ_TIME_INVALID', page: 8 })]);
    expect(r.readTime.undated).toEqual([]);
  });

  it('reads a page at its own read time over the exportDate option, and says so', () => {
    const pages = dated(walk(), () => '2026-12-04T17:26:00Z');
    for (const id of NEWEST) delete rowAt(pages, id, 1).row.batch;
    const r = verifyBulkExport(pages, { ...pinned, exportDate: '2026-12-04T18:00:00Z' });
    expect(r.valid).toBe(true);
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:26:00Z', source: 'pages' });
    expect(r.walk.notes).toContain('exportDate 2026-12-04T18:00:00Z was given, and every page states its own read time (exportMetadata.exportDate): each page was read at its own.');
  });

  it('dates only the pages that state no read time with the exportDate option, and reports each chain\'s source', () => {
    const pages = dated(walk(), (i) => (i === 0 ? '2026-12-04T05:54:00Z' : undefined));
    for (const id of NEWEST) delete rowAt(pages, id, 1).row.batch;
    const r = verifyBulkExport(pages, { ...pinned, exportDate: '2026-12-04T17:26:00Z' });
    expect(r.valid).toBe(true);
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:26:00Z', source: 'mixed' });
    expect(r.readTime.chains.find((c) => c.chainKey === FIRST)).toEqual({ chainKey: FIRST, exportDate: '2026-12-04T05:54:00Z', source: 'pages' });
    expect(r.readTime.chains.find((c) => c.chainKey === SPLIT)).toEqual({ chainKey: SPLIT, exportDate: '2026-12-04T17:26:00Z', source: 'mixed' });
    expect(r.readTime.chains.find((c) => c.chainKey === NEWEST[0])).toEqual({ chainKey: NEWEST[0], exportDate: '2026-12-04T17:26:00Z', source: 'option' });
  });

  it('reads a page whose exportDate is not an instant as stating none, and notes it', () => {
    const pages = dated(walk(), (i) => (i === 7 ? 'yesterday' : '2026-12-04T17:26:00Z'));
    for (const id of NEWEST) delete rowAt(pages, id, 1).row.batch;
    const r = verifyBulkExport(pages, pinned);
    expect(r.brokenAt?.code).toBe('BATCH_UNATTESTED');
    expect(r.readTime.undated).toEqual(NEWEST.map((chainKey) => ({ chainKey, position: 1 })));
    expect(r.walk.notes).toContain('Page 8\'s exportMetadata.exportDate "yesterday" is not an RFC 3339 instant, so the page was read as stating no read time.');
  });

  it('reads exportDate and hasMore from an NDJSON page\'s metadata line', () => {
    const [first, last] = livePages('bulk-ndjson');
    const edit = (text: string, fields: Record<string, unknown>): string => {
      const [meta, ...rest] = text.split('\n');
      return [JSON.stringify({ ...JSON.parse(meta!), ...fields }), ...rest].join('\n');
    };
    const ok = verifyBulkExport([edit(first!, { exportDate: '2026-12-04T17:00:00Z', hasMore: true }), edit(last!, { exportDate: '2026-12-04T17:26:00Z', hasMore: false })], pinned);
    expect(ok.walk.endsAtNullCursor).toBe(true);
    expect(ok.readTime).toMatchObject({ exportDate: '2026-12-04T17:26:00Z', source: 'pages' });
    const short = verifyBulkExport([edit(first!, {}), edit(last!, { hasMore: true })], pinned);
    expect(short.walk.endsAtNullCursor).toBe(false);
    expect(short.walk.incomplete.some((s) => s.startsWith('Page 2 states hasMore true with nextCursor null'))).toBe(true);
  });
});

describe('verifyBulkExport: what it refuses and what holds nothing', () => {
  it('reads a walk with no entry as no verdict', () => {
    const page = walk().at(-1)!;
    Object.assign(page, { data: [], chainMetadata: { firstPosition: null, lastPosition: null, hashChainValid: true } });
    const r = verifyBulkExport(page, pinned);
    expect(r.verdict).toBeNull();
    expect(r.empty).toBe(true);
    expect(r.valid).toBe(false);
    expect(r.chains).toEqual([]);
    expect(r.totalEntries).toBe(0);
    expect(r.keyTrust).toBeNull();
  });

  it('refuses the schema-chain export, an unknown option and expectedEntryCount by name', () => {
    expect(() => verifyBulkExport(livePages('schema-json'))).toThrow(/verifySchemaChainExport reads it/);
    expect(() => verifyBulkExport(walk(), { expectedEntryCount: 3 } as never)).toThrow(/expectedEntryCount/);
    expect(() => verifyBulkExport([])).toThrow(/holds no page/);
    expect(() => verifyBulkExport(walk(), { trustAnchor: pin } as never)).toThrow(TypeError);
    expect(() => verifyBulkExport('{"kind":"entry"}\n{"kind":"entry"}')).toThrow(/before any kind:"metadata" line/);
    const empty = walk().at(-1)!;
    empty.data = [];
    expect(() => verifyBulkExport(empty, { trustAnchors: ['nope'] })).toThrow(TypeError);
  });

  it('verifyAuditExport names the function that reads a page', () => {
    expect(() => verifyAuditExport(walk()[0] as unknown as RecordAuditExportInput)).toThrow(/with verifyBulkExport/);
    expect(() => verifyAuditExport(livePages('schema-json')[0] as unknown as RecordAuditExportInput)).toThrow(/with verifySchemaChainExport/);
  });
});
