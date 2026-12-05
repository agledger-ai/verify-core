import { describe, expect, it } from 'vitest';
import type { SchemaChainExportPage } from '../export-pages.js';
import { schemaCheckpointKey, verifySchemaChainExport } from '../schema-chain-export.js';
import { verifyBulkExport } from '../bulk-export.js';
import { livePages, livePin } from './bulk-fixtures.js';

const NO_CURSOR = 'No page states the cursor it was requested with (exportMetadata.cursor, from Server 4.0.0), so a page missing between two given pages is seen only where a chain shows it.';

const pin = livePin();
const pinned = { trustAnchors: [pin] };
const walk = (): SchemaChainExportPage[] => livePages('schema-json');

const ORG = '01a23f95-ffb9-7fd5-99db-01662f3642a7';
const KEY = 'aae1d7f9-6a48-87e2-9ef7-2a245584c602';
const OTHER_ORG = '01a23f95-0000-7000-8000-000000000001';

/** Pages 1 and 2 of the walk, the second edited to end it, as a Server would serve a chain of six. */
const endedAtSix = (): SchemaChainExportPage[] => {
  const [a, b] = walk();
  Object.assign(b!, { hasMore: false, nextCursor: null });
  return [a!, b!];
};

describe('schemaCheckpointKey', () => {
  it('derives the key the Server files the chain under', () => {
    expect(schemaCheckpointKey(ORG)).toBe(KEY);
    expect(walk()[0]!.chainMetadata.checkpointKey).toBe(KEY);
    expect(schemaCheckpointKey(null)).toBe(livePages('schema-serverwide')[0]!.chainMetadata.checkpointKey);
  });
});

describe('verifySchemaChainExport: a whole walk', () => {
  it('reads trusted under the vault key\'s pin, held to the first page\'s count and checkpoint', () => {
    const r = verifySchemaChainExport(walk(), pinned);
    expect(r.kind).toBe('schema-chain');
    expect(r.verdict).toBe('trusted');
    expect(r.valid).toBe(true);
    expect(r.walk).toEqual({ pages: 3, entries: 8, endsAtNullCursor: true, incomplete: [], notes: [NO_CURSOR], order: [0, 1, 2], cursors: 'none' });
    expect(r).toMatchObject({ orgId: ORG, orgIdSource: 'signed', checkpointKey: KEY, totalEntries: 8, verifiedEntries: 8 });
    expect(r.chains).toHaveLength(1);
    const chain = r.chains[0]!;
    expect(chain).toMatchObject({ chainKey: KEY, chain: 'schema', extent: 'whole', firstPosition: 1, lastPosition: 8 });
    expect(chain.result.entryCount).toEqual({ expectedEntries: 6, statedEntries: 8 });
    expect(chain.result.checkpointEvidence).toMatchObject({ position: 6, state: 'verified' });
    expect(r.serverStatement).toEqual({ chainIntegrity: true, chainIntegrityReason: null, brokenAtPosition: null, total: 8 });
    // The live pages predate exportMetadata.exportDate: the checkpoint block's read time dates them.
    expect(r.readTime).toMatchObject({ exportDate: walk()[2]!.chainMetadata.checkpointEvidence!.evidenceReadAt, source: 'checkpoint_evidence', undated: [] });
    expect(r.readTime.chains).toEqual([{ chainKey: KEY, exportDate: walk()[2]!.chainMetadata.checkpointEvidence!.evidenceReadAt, source: 'checkpoint_evidence' }]);
  });

  it('reads unanchored with no pin', () => {
    expect(verifySchemaChainExport(walk()).verdict).toBe('unanchored');
  });

  it('reads the NDJSON page the same', () => {
    const r = verifySchemaChainExport(livePages('schema-ndjson'), pinned);
    expect(r.verdict).toBe('trusted');
    expect(r.walk).toMatchObject({ pages: 1, entries: 8, endsAtNullCursor: true });
  });

  it('reads each page at its own exportDate, over the option and the checkpoint block', () => {
    const pages = walk();
    pages.forEach((p, i) => { p.exportMetadata.exportDate = `2026-12-04T17:3${i}:00Z`; });
    const r = verifySchemaChainExport(pages, { ...pinned, exportDate: '2026-12-04T18:00:00Z' });
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:32:00Z', source: 'pages' });
    expect(r.readTime.chains).toEqual([{ chainKey: KEY, exportDate: '2026-12-04T17:32:00Z', source: 'pages' }]);
    expect(r.walk.notes).toContain('exportDate 2026-12-04T18:00:00Z was given, and every page states its own read time (exportMetadata.exportDate): each page was read at its own.');
    expect(r.verdict).toBe('trusted');
  });

  it('takes the read time the caller gives over the checkpoint block, on pages that state none', () => {
    const r = verifySchemaChainExport(walk(), { ...pinned, exportDate: '2026-12-04T17:30:00Z' });
    expect(r.readTime).toMatchObject({ exportDate: '2026-12-04T17:30:00Z', source: 'option' });
    expect(r.verdict).toBe('trusted');
  });

  it('holds the chain to expectedEntryCount when the caller gives one', () => {
    expect(verifySchemaChainExport(walk(), { ...pinned, expectedEntryCount: 8 }).verdict).toBe('trusted');
    expect(verifySchemaChainExport(walk(), { ...pinned, expectedEntryCount: 9 }).brokenAt?.code).toBe('CHAIN_POSITION_GAP');
  });
});

describe('verifySchemaChainExport: a walk that does not hold the whole chain', () => {
  it('reads a walk that starts above position 1 as a slice, held to the checkpoint inside it', () => {
    const r = verifySchemaChainExport(walk().slice(1), { ...pinned, expectedEntryCount: 8 });
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete).toEqual(['The walk starts at position 4, not at the chain\'s first entry: the pages before it are not here.']);
    expect(r.walk.notes).toEqual([NO_CURSOR, 'expectedEntryCount was not applied: the walk holds a slice of the chain, not the whole chain.']);
    expect(r.chains[0]).toMatchObject({ extent: 'slice', firstPosition: 4, lastPosition: 8, sliceReason: 'The walk holds positions 4 to 8; positions 1 to 3 are not in it.' });
    expect(r.chains[0]!.result.checkpointEvidence).toMatchObject({ position: 6, state: 'verified' });
    expect(r.verdict).toBe('unanchored');
    expect(r.valid).toBe(true);
  });

  it('reads a walk that stops on a page with a nextCursor as a slice', () => {
    const r = verifySchemaChainExport(walk().slice(0, 2), pinned);
    expect(r.walk.incomplete).toEqual(['The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk.']);
    expect(r.walk.notes).toEqual([NO_CURSOR, 'chainMetadata.checkpointEvidence was not applied: the walk holds a slice of the chain that does not reach both the checkpoint\'s position and the tip the block was read at.']);
    expect(r.chains[0]!.extent).toBe('slice');
    expect(r.chains[0]!.result.checkpointEvidence.state).toBe('absent');
    expect(r.verdict).toBe('unanchored');
  });

  it('fails a walk that ends short of the count its first page states', () => {
    const r = verifySchemaChainExport(endedAtSix(), pinned);
    expect(r.walk.endsAtNullCursor).toBe(true);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: KEY, position: 7, code: 'CHAIN_POSITION_GAP' });
  });

  it('fails a walk cut below its signed checkpoint CHECKPOINT_ROW_MISSING', () => {
    const pages = endedAtSix();
    pages[1]!.data.pop();
    for (const p of pages) p.total = 5;
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ chainKey: KEY, code: 'CHECKPOINT_ROW_MISSING' });
  });

  it('reads pages whose total disagrees as not one walk', () => {
    const pages = walk();
    pages[2]!.total = 9;
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.walk.incomplete).toEqual(['Page 3 states the walk began with 9 entries, and page 1 8: the pages are not one walk.']);
    expect(r.verdict).toBe('unanchored');
  });

  it('reads a cursor that resumes elsewhere as not one walk', () => {
    const pages = walk();
    pages.splice(1, 0, structuredClone(pages[0]!));
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.walk.incomplete.some((s) => /the pages overlap/.test(s))).toBe(true);
  });
});

describe('verifySchemaChainExport: the chain\'s identity', () => {
  it('fails a stated org that differs from the one every entry signs', () => {
    const pages = walk();
    for (const p of pages) Object.assign(p.chainMetadata, { orgId: OTHER_ORG, checkpointKey: schemaCheckpointKey(OTHER_ORG) });
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r).toMatchObject({ orgId: ORG, orgIdSource: 'signed', checkpointKey: KEY });
    expect(r.brokenAt).toMatchObject({ chainKey: KEY, position: 1, code: 'CHAIN_PAYLOAD_BINDING_MISMATCH' });
    expect(r.brokenAt?.detail).toBe(`The entry signs org ${ORG}, and chainMetadata.orgId states org ${OTHER_ORG}: the unsigned metadata was edited, or the entry is another chain's.`);
  });

  it('fails a stated checkpointKey that is not the one derived from the org', () => {
    const pages = walk();
    pages[1]!.chainMetadata.checkpointKey = schemaCheckpointKey(OTHER_ORG);
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.findings).toEqual([expect.objectContaining({ code: 'CHAIN_PAYLOAD_BINDING_MISMATCH', page: 2 })]);
  });

  it('fails an entry filed under a record', () => {
    const pages = walk();
    pages[0]!.data[1]!.recordId = '01a23f96-8044-7374-9ac5-7fa03a4ba4f1';
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt).toMatchObject({ position: 2, code: 'CHAIN_PAYLOAD_BINDING_MISMATCH' });
  });

  it('fails an entry whose type was relabelled', () => {
    const pages = walk();
    pages[0]!.data[0]!.entryType = 'SCHEMA_IMPORTED';
    const r = verifySchemaChainExport(pages, pinned);
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.position).toBe(1);
  });

  it('fails an edited payload and an edited link', () => {
    const pages = walk();
    (pages[1]!.data[0]!.payload as Record<string, unknown>)['version'] = '99';
    expect(verifySchemaChainExport(pages, pinned).brokenAt).toMatchObject({ position: 4 });
    const again = walk();
    again[2]!.data[0]!.previousHash = '00'.repeat(32);
    expect(verifySchemaChainExport(again, pinned).brokenAt).toMatchObject({ position: 7 });
  });

  it('refuses pages of two chains, and a bulk page by name', () => {
    const pages = walk();
    pages[2]!.chainMetadata.orgId = OTHER_ORG;
    expect(() => verifySchemaChainExport(pages)).toThrow(/page 3 is of the schema chain of org 01a23f95-0000/);
    expect(() => verifySchemaChainExport(livePages('bulk-json'))).toThrow(/verifyBulkExport reads it/);
    expect(() => verifyBulkExport(walk())).toThrow(/verifySchemaChainExport reads it/);
  });
});

describe('verifySchemaChainExport: a chain with no entry', () => {
  it('reads the Server-wide chain with no registration as no verdict', () => {
    const r = verifySchemaChainExport(livePages('schema-serverwide'), pinned);
    expect(r.verdict).toBeNull();
    expect(r.empty).toBe(true);
    expect(r.valid).toBe(false);
    expect(r.chains).toEqual([]);
    expect(r).toMatchObject({ orgId: null, orgIdSource: 'stated', checkpointKey: schemaCheckpointKey(null) });
    expect(r.serverStatement.total).toBe(0);
  });
});

describe('verifySchemaChainExport: the payload a row carries beside what its entry signs', () => {
  it('lists the payload keys nothing signs, and reads an edit to one trusted', () => {
    const before = verifySchemaChainExport(walk(), pinned);
    expect(before.verdict).toBe('trusted');
    expect(before.unsignedProjectionFields).toEqual(expect.arrayContaining(['payload.compatibility', 'payload.importedBy', 'payload.publisherId', 'payload.registeredBy']));
    const pages = walk();
    Object.assign(pages[0]!.data[1]!.payload as Record<string, unknown>, { publisherId: 'someone-else', registeredBy: 'x', compatibility: 'NONE' });
    expect(verifySchemaChainExport(pages, pinned).verdict).toBe('trusted');
  });

  it('fails a key added to the payload, or a second name of a signed field, CHAIN_PAYLOAD_BINDING_MISMATCH', () => {
    for (const extra of [{ note: 'added' }, { schemaType: 'other-type' }, { importedBy: 'x' }]) {
      const pages = walk();
      Object.assign(pages[0]!.data[1]!.payload as Record<string, unknown>, extra);
      const r = verifySchemaChainExport(pages, pinned);
      expect(r.verdict).toBe('failed');
      expect(r.brokenAt).toMatchObject({ code: 'CHAIN_PAYLOAD_BINDING_MISMATCH', position: 2 });
      expect(r.brokenAt?.detail).toMatch(new RegExp(`payload carries "${Object.keys(extra)[0]}"`));
    }
  });

  it('still fails a change to a signed field', () => {
    const pages = walk();
    (pages[0]!.data[1]!.payload as Record<string, unknown>)['manifestDigest'] = `sha256:${'ab'.repeat(32)}`;
    expect(verifySchemaChainExport(pages, pinned).brokenAt?.code).toBe('CHAIN_PAYLOAD_BINDING_MISMATCH');
  });
});

describe('verifySchemaChainExport: pages given in any order', () => {
  it('puts them in walk order by first position, and reads them as the walk', () => {
    const [a, b, c] = walk();
    const r = verifySchemaChainExport([c!, a!, b!], pinned);
    expect(r.walk.order).toEqual([1, 2, 0]);
    expect(r.walk.endsAtNullCursor).toBe(true);
    expect(r.verdict).toBe('trusted');
  });

  it('reads a walk that stops before its end at best unanchored, whatever holds its chain', () => {
    const [a, b] = walk();
    const r = verifySchemaChainExport([b!, a!], pinned);
    expect(r.walk.endsAtNullCursor).toBe(false);
    expect(r.verdict).toBe('unanchored');
    expect(r.capped.map((x) => x.reason)).toEqual(['walk_not_read_to_end']);
  });
});
