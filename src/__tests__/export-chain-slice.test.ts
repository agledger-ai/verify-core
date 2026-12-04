import { describe, expect, it } from 'vitest';
import { verifyExportChain, type RecordAuditExportInput } from '../audit-export.js';
import { verifyChain } from '../chain.js';
import { sealed } from './history-seal-fixtures.js';

/**
 * A run of a chain read as a slice (verifyChain's `slice` option): the history
 * seal of an ML-DSA move is compared with an entry only where the run holds
 * the sealed position, and a sealed position outside the run is no failure of
 * the run.
 */
const pinOf = (b: ReturnType<typeof sealed>) => ({ trustAnchors: [`sha256:${b.pq.digest}`] });
const withEntries = (exp: RecordAuditExportInput, positions: number[]): RecordAuditExportInput => ({
  ...exp,
  exportMetadata: { ...exp.exportMetadata, totalEntries: positions.length, expectedEntries: null },
  entries: exp.entries.filter((e) => positions.includes(e.chainPosition as number)),
});

describe('a slice of a sealed chain', () => {
  it('compares the seal with the entry at its position when the run holds it', () => {
    const b = sealed();
    const prev = b.exp.entries[0]!.integrity.payloadHash;
    const r = verifyExportChain(withEntries(b.exp, [2, 3]), pinOf(b), { slice: { startPosition: 2, previousHash: prev } });
    expect(r.valid).toBe(true);
    const wrong = sealed({ leafHash: 'cc'.repeat(32) });
    const bad = verifyExportChain(withEntries(wrong.exp, [2, 3]), pinOf(wrong), { slice: { startPosition: 2, previousHash: wrong.exp.entries[0]!.integrity.payloadHash } });
    expect(bad.verdict).toBe('failed');
  });

  it('does not compare a sealed position above a run whose tip is open, and does on a closed one', () => {
    const b = sealed();
    const open = verifyExportChain(withEntries(b.exp, [1, 2]), pinOf(b), { slice: { startPosition: 1, previousHash: null, openEnd: true } });
    expect(open.valid).toBe(true);
    const closed = verifyExportChain(withEntries(b.exp, [1, 2]), pinOf(b), { slice: { startPosition: 1, previousHash: null } });
    expect(closed.verdict).toBe('failed');
  });

  it('refuses a malformed slice', () => {
    for (const slice of [{ startPosition: 0, previousHash: null }, { startPosition: 1.5, previousHash: null }, { startPosition: 2, previousHash: 3 }, { startPosition: 2, previousHash: null, openEnd: 'yes' }]) {
      expect(() => verifyChain([], new Map(), { slice } as never)).toThrow(/^slice must be/);
    }
  });
});
