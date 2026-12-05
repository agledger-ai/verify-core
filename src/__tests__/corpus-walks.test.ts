import { describe, it, expect } from 'vitest';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyAuditExport } from '../audit-export.js';
import type { RecordAuditExportInput, VerifyExportOptions, VerifyExportResult } from '../audit-export.js';
import { verifyBulkExport, type VerifyBulkExportResult } from '../bulk-export.js';
import type { BulkExportPage, SchemaChainExportPage } from '../export-pages.js';
import { algorithmByName, runtimeCanCompute, type AgentPublicKeyJwk } from '../primitives.js';
import { verifySchemaChainExport, type VerifySchemaChainExportResult } from '../schema-chain-export.js';
import { corpusGateProblems, unknownFields, type KindCoverage } from './corpus-gate.js';

/**
 * The walk, anchor and attestation kinds of the conformance corpus
 * (`manifest-bulk.json`, `manifest-schema-chain.json`, `manifest-anchor.json`,
 * `manifest-attestation.json`), run by the rules in the corpus's own SPEC.md.
 *
 * Each vector is given only what its manifest names: the pages of a walk, the
 * record export beside its anchor documents or compliance records, and the
 * options the manifest lists. No read time is passed: a walk is dated by its
 * pages' own `exportMetadata.exportDate`. Everything the manifest states is
 * asserted: pass or fail, the failure code, position and chain, the verdict,
 * the chains a walk holds and whether it is complete. A field or option this
 * runner does not read fails the vector, so nothing the manifest states goes
 * unasserted.
 *
 * The gate at the top holds the corpus to the kinds the runners here know:
 * a manifest or a `kind` added by a later Server fails the suite until a
 * runner reads it.
 */

const CONFORMANCE_DIR = join(import.meta.dirname, '..', '..', 'testdata', 'conformance');

/** What this package does with each kind of the corpus. */
const COVERAGE: KindCoverage = {
  export: 'run',
  federation: 'run',
  bulk: 'run',
  'schema-chain': 'run',
  anchor: 'run',
  attestation: 'run',
  dump: { elsewhere: 'A dump directory is read by @agledger/verify, whose corpus runner executes every dump vector.' },
};

interface Options {
  keysFile?: string;
  requireKeyId?: string;
  requireSuppliedKeys?: boolean;
  trustAnchors?: string[];
  agentKeysFile?: string;
}

interface Vector {
  file: string;
  kind: 'bulk' | 'schema-chain' | 'anchor' | 'attestation';
  expect: 'pass' | 'fail';
  failureCode?: string;
  brokenAt?: number;
  brokenChain?: string;
  expectVerdict?: string;
  requiresAlgorithms: string[];
  options?: Options;
  expectSignatureCoverage?: { signed: number; unsigned: number; skipped: number };
  pages?: string[];
  expectChains?: Array<{ chainKey: string; firstPosition: number; lastPosition: number; entries: number }>;
  expectWalkComplete?: boolean;
  export?: string;
  anchorDocuments?: Array<{ file: string; objectKey: string }>;
  complianceRecords?: string[];
  note?: string;
}

const COMMON = ['file', 'kind', 'expect', 'failureCode', 'brokenAt', 'expectVerdict', 'requiresAlgorithms', 'options', 'expectSignatureCoverage', 'note'];
const FIELDS: Record<Vector['kind'], string[]> = {
  bulk: [...COMMON, 'pages', 'expectChains', 'expectWalkComplete', 'brokenChain'],
  'schema-chain': [...COMMON, 'pages', 'expectChains', 'expectWalkComplete'],
  anchor: [...COMMON, 'export', 'anchorDocuments'],
  attestation: [...COMMON, 'export', 'complianceRecords'],
};
const OPTIONS = ['keysFile', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'agentKeysFile'];

const loadJson = <T>(rel: string): T => JSON.parse(readFileSync(join(CONFORMANCE_DIR, rel), 'utf8')) as T;

/** The verifier options a vector's `options` name, and nothing else. */
function optionsOf(v: Vector): VerifyExportOptions {
  const o: VerifyExportOptions = {};
  if (v.options?.keysFile !== undefined) o.publicKeys = loadJson<Record<string, string>>(v.options.keysFile);
  if (v.options?.requireKeyId !== undefined) o.requireKeyId = v.options.requireKeyId;
  if (v.options?.requireSuppliedKeys === true) o.requireSuppliedKeys = true;
  if (v.options?.trustAnchors !== undefined) o.trustAnchors = v.options.trustAnchors;
  if (v.options?.agentKeysFile !== undefined) o.agentKeys = loadJson<AgentPublicKeyJwk[]>(v.options.agentKeysFile);
  return o;
}

/** A page file as the Server served it: a JSON body, or NDJSON text. */
const pageOf = (rel: string): unknown => (rel.endsWith('.ndjson') ? readFileSync(join(CONFORMANCE_DIR, rel), 'utf8') : loadJson<unknown>(rel));

/**
 * A walk over a `from` or `to` window, or one that stops before its end:
 * SPEC.md has such a vector assert no verdict. Read from the manifest (a chain
 * held from above position 1, a walk not complete) and from the query the
 * pages were served under.
 */
function windowed(v: Vector, r: VerifyBulkExportResult | VerifySchemaChainExportResult): boolean {
  if (v.expectWalkComplete === false) return true;
  if (v.expectChains?.some((c) => c.firstPosition > 1) === true) return true;
  return r.kind === 'bulk' && (r.query.filter?.from != null || r.query.filter?.to != null);
}

function assertWalk(v: Vector, r: VerifyBulkExportResult | VerifySchemaChainExportResult): void {
  expect(r.valid, JSON.stringify(r.brokenAt ?? r.walk.incomplete)).toBe(v.expect === 'pass');
  if (v.expectVerdict !== undefined) expect(r.verdict).toBe(v.expectVerdict);
  else if (v.expect === 'pass' && v.options?.trustAnchors !== undefined && !windowed(v, r)) expect(r.verdict).toBe('trusted');
  if (v.expect === 'fail') {
    expect(r.brokenAt?.code).toBe(v.failureCode);
    if (v.brokenAt !== undefined) expect(r.brokenAt?.position).toBe(v.brokenAt);
    if (v.brokenChain !== undefined) expect(r.brokenAt?.chainKey).toBe(v.brokenChain);
  }
  if (v.expectWalkComplete !== undefined) expect(r.walk.endsAtNullCursor).toBe(v.expectWalkComplete);
  if (v.expectChains !== undefined) {
    const held = r.chains.map((c) => ({ chainKey: c.chainKey, firstPosition: c.firstPosition, lastPosition: c.lastPosition, entries: c.result.totalEntries }));
    const order = (a: { chainKey: string }, b: { chainKey: string }): number => a.chainKey.localeCompare(b.chainKey);
    expect(held.sort(order)).toEqual([...v.expectChains].sort(order));
  }
}

function assertExport(v: Vector, r: VerifyExportResult): void {
  expect(r.valid, JSON.stringify(r.brokenAt)).toBe(v.expect === 'pass');
  if (v.expectVerdict !== undefined) expect(r.verdict).toBe(v.expectVerdict);
  else if (v.expect === 'pass' && v.options?.trustAnchors !== undefined) expect(r.verdict).toBe('trusted');
  if (v.expect === 'fail') {
    expect(r.brokenAt?.code).toBe(v.failureCode);
    if (v.brokenAt !== undefined) expect(r.brokenAt?.position).toBe(v.brokenAt);
  }
  if (v.expectSignatureCoverage !== undefined) {
    expect({ signed: r.signatureCoverage.signed, unsigned: r.signatureCoverage.unsigned, skipped: r.signatureCoverage.skipped }).toEqual(v.expectSignatureCoverage);
  }
}

function run(v: Vector): void {
  const options = optionsOf(v);
  switch (v.kind) {
    case 'bulk':
      assertWalk(v, verifyBulkExport((v.pages ?? []).map(pageOf) as Array<BulkExportPage | string>, options));
      return;
    case 'schema-chain':
      assertWalk(v, verifySchemaChainExport((v.pages ?? []).map(pageOf) as Array<SchemaChainExportPage | string>, options));
      return;
    case 'anchor':
      assertExport(v, verifyAuditExport(loadJson<RecordAuditExportInput>(v.export as string), {
        ...options,
        anchorDocuments: (v.anchorDocuments ?? []).map((d) => ({ source: d.file, document: loadJson<unknown>(d.file), objectKey: d.objectKey })),
      }));
      return;
    case 'attestation':
      assertExport(v, verifyAuditExport(loadJson<RecordAuditExportInput>(v.export as string), {
        ...options,
        complianceRecords: (v.complianceRecords ?? []).map((f) => loadJson<never>(f)),
      }));
      return;
    default:
      throw new Error(`vector ${String((v as { file?: string }).file)}: kind ${JSON.stringify((v as { kind?: string }).kind)} has no runner here`);
  }
}

describe('verify-core conformance corpus: every manifest and kind is run', () => {
  it('holds no manifest or kind this package\'s runners do not know', () => {
    expect(corpusGateProblems(CONFORMANCE_DIR, COVERAGE)).toEqual([]);
  });

  it('fails on a manifest or a kind no runner knows (a temp copy with a bogus manifest)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'corpus-gate-'));
    try {
      cpSync(join(CONFORMANCE_DIR, 'manifest-bulk.json'), join(dir, 'manifest-bulk.json'));
      writeFileSync(join(dir, 'manifest-ledger-diff.json'), JSON.stringify({ vectors: [{ file: 'ledger-diff/a', kind: 'ledger-diff', expect: 'pass' }] }));
      const bulk = JSON.parse(readFileSync(join(dir, 'manifest-bulk.json'), 'utf8')) as { vectors: Array<Record<string, unknown>> };
      bulk.vectors.push({ ...bulk.vectors[0], file: 'bulk/stray', kind: 'stray' });
      writeFileSync(join(dir, 'manifest-bulk.json'), JSON.stringify(bulk));
      expect(corpusGateProblems(dir, COVERAGE)).toEqual([
        'manifest-bulk.json: vector bulk/stray has kind "stray", not "bulk".',
        'manifest-ledger-diff.json: a manifest no runner here knows. Add its kind to the corpus runners.',
      ]);
      expect(corpusGateProblems(dir, { ...COVERAGE, bulk: undefined } as unknown as KindCoverage)).toContain('manifest-bulk.json: kind bulk is neither run here nor placed elsewhere.');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails a vector that carries a field or option no runner asserts', () => {
    expect(unknownFields({ file: 'x', kind: 'bulk', expectHeads: 3 }, FIELDS.bulk)).toEqual(['expectHeads']);
    expect(() => run({ file: 'bulk/x', kind: 'tip-list' } as unknown as Vector)).toThrow(/has no runner here/);
  });
});

for (const kind of ['bulk', 'schema-chain', 'anchor', 'attestation'] as const) {
  const vectors = loadJson<{ vectors: Vector[] }>(`manifest-${kind}.json`).vectors;
  describe(`verify-core conformance corpus (${kind} kind)`, () => {
    it('carries vectors', () => {
      expect(vectors.length).toBeGreaterThan(0);
    });
    for (const v of vectors) {
      const label = `${v.file} -> ${v.expect}${v.failureCode !== undefined ? ` (${v.failureCode})` : ''}`;
      // The one reason a vector is skipped: this host cannot compute an algorithm it names.
      const missing = v.requiresAlgorithms.filter((name) => {
        const algorithm = algorithmByName(name);
        return algorithm === null || !runtimeCanCompute(algorithm);
      });
      it.skipIf(missing.length > 0)(label, () => {
        expect(unknownFields(v as unknown as Record<string, unknown>, FIELDS[kind])).toEqual([]);
        expect(unknownFields(v.options ?? {}, OPTIONS)).toEqual([]);
        run(v);
      });
    }
  });
}
