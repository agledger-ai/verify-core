/**
 * Export pages from Server 4.0.0 state the cursor each was requested with
 * (`exportMetadata.cursor`): null on the first page, page N's nextCursor on
 * page N+1. A walk is put in order by it, and a page missing before or
 * between the pages given shows as a break in the link.
 */
import { describe, expect, it } from 'vitest';
import { verifyBulkExport } from '../bulk-export.js';
import { walkOrder, type BulkExportPage, type SchemaChainExportPage } from '../export-pages.js';
import { verifySchemaChainExport } from '../schema-chain-export.js';
import { livePages, livePin } from './bulk-fixtures.js';

const pinned = { trustAnchors: [livePin()] };

function stamped<P extends BulkExportPage | SchemaChainExportPage>(pages: P[]): P[] {
  return pages.map((p, i) => ({ ...p, exportMetadata: { ...p.exportMetadata, cursor: i === 0 ? null : pages[i - 1]!.nextCursor } }));
}
const bulk = (): BulkExportPage[] => stamped(livePages('bulk-json'));
const schema = (): SchemaChainExportPage[] => stamped(livePages('schema-json'));

describe('a bulk walk whose pages state their cursor', () => {
  it('reads every page linked as one walk, with no note', () => {
    const r = verifyBulkExport(bulk(), pinned);
    expect(r.verdict).toBe('trusted');
    expect(r.walk).toMatchObject({ endsAtNullCursor: true, incomplete: [], notes: [], cursors: 'all' });
  });

  it('puts pages given in any order in walk order by their cursors', () => {
    const pages = bulk();
    const shuffled = [pages[5]!, pages[0]!, pages[7]!, pages[2]!, pages[1]!, pages[6]!, pages[3]!, pages[4]!];
    expect(walkOrder(shuffled as never, 'bulk')).toEqual([1, 4, 3, 6, 7, 0, 5, 2]);
    const r = verifyBulkExport(shuffled, pinned);
    expect(r.verdict).toBe('trusted');
    expect(r.walk.order).toEqual([1, 4, 3, 6, 7, 0, 5, 2]);
  });

  it('reads a middle page missing as not one walk, at best unanchored, though every chain it holds is whole', () => {
    const pages = bulk();
    // Find a middle page whose removal leaves no chain starting above 1.
    const r = verifyBulkExport([...pages.slice(0, 3), ...pages.slice(4)], pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete).toContain('Page 4 was requested with a cursor other than page 3\'s nextCursor: a page between them is missing, or the pages are not one walk.');
    expect(r.verdict).not.toBe('trusted');
    expect(r.capped.map((c) => c.reason)).toContain('walk_not_read_to_end');
  });

  it('reads a walk whose first page is missing as not one walk', () => {
    const r = verifyBulkExport(bulk().slice(1), pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete[0]).toMatch(/^The first page was requested with a cursor/);
    expect(r.verdict).not.toBe('trusted');
  });

  it('reads a second page requested with no cursor as another walk', () => {
    const pages = bulk();
    pages[3] = { ...pages[3]!, exportMetadata: { ...pages[3]!.exportMetadata, cursor: null } };
    const r = verifyBulkExport(pages, pinned);
    expect(r.walk.incomplete.some((x) => /requested with no cursor, so it starts another walk/.test(x))).toBe(true);
    expect(r.verdict).not.toBe('trusted');
  });

  it('reads a page that states no cursor beside pages that do as not one walk', () => {
    const pages = bulk();
    const { cursor: _c, ...meta } = pages[2]!.exportMetadata;
    pages[2] = { ...pages[2]!, exportMetadata: meta };
    const r = verifyBulkExport(pages, pinned);
    expect(r.walk.incomplete).toContain('Page 3 states no cursor it was requested with, and other pages do: they are not one walk from one Server.');
    expect(r.walk.cursors).toBe('some');
  });
});

describe('a schema-chain walk whose pages state their cursor', () => {
  it('reads the pages linked as one walk, and a missing middle page as not one walk', () => {
    expect(verifySchemaChainExport(schema(), pinned).walk).toMatchObject({ endsAtNullCursor: true, incomplete: [], notes: [], cursors: 'all' });
    const pages = schema();
    const r = verifySchemaChainExport([pages[0]!, pages[2]!], pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete).toContain('Page 2 was requested with a cursor other than page 1\'s nextCursor: a page between them is missing, or the pages are not one walk.');
    expect(r.verdict).not.toBe('trusted');
  });

  it('puts the pages in walk order by their cursors', () => {
    const pages = schema();
    const r = verifySchemaChainExport([pages[2]!, pages[0]!, pages[1]!], pinned);
    expect(r.walk.order).toEqual([1, 2, 0]);
    expect(r.verdict).toBe('trusted');
  });
});
