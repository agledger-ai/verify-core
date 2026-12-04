import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyAuditExport } from '../audit-export.js';
import type { RecordAuditExportInput, VerifyExportOptions } from '../audit-export.js';
import type { FailureCode } from '../failures.js';
import { algorithmByName, runtimeCanCompute, type AgentPublicKeyJwk } from '../primitives.js';
import type { Verdict } from '../key-statements.js';

/**
 * EXPORT-kind conformance corpus runner.
 *
 * Reads testdata/conformance/manifest-export.json and replays every vector
 * through verifyAuditExport, the same entrypoint the SDK /verify subpath, the
 * CLI, and the MCP server call. This is the anti-drift seam: a pass vector that
 * fails (or a fail vector that passes / returns the wrong canonical code) means
 * the Server wire format and the verifier have diverged, and the test fails
 * loudly. The fixtures are REAL `/audit-export` output produced and owned by
 * the Server; regenerate (on a wire-format change) with the Server's
 * conformance generator. They must mirror real output exactly, never a
 * bilingual superset.
 */

const HERE = import.meta.dirname;
// src/__tests__ -> repo root is two levels up (corpus vendored at repo root;
// the Server owns generation, this repo pins the export-kind slice).
const CONFORMANCE_DIR = join(HERE, '..', '..', 'testdata', 'conformance');
const MANIFEST_PATH = join(CONFORMANCE_DIR, 'manifest-export.json');

interface SignatureCoverageAssertion {
  signed: number;
  unsigned: number;
  skipped: number;
}

interface ManifestVector {
  file: string;
  kind: 'export' | 'dump';
  expect: 'pass' | 'fail';
  failureCode?: FailureCode;
  brokenAt?: number;
  options?: {
    keysFile?: string;
    requireKeyId?: string;
    requireSuppliedKeys?: boolean;
    trustAnchors?: string[];
    /**
     * A JSON array of agent cert public keys (JWKs). Unmapped, a vector that
     * expects `CHAIN_AGENT_SIGNATURE_INVALID` runs with no agent keys, the
     * check reports `skipped_no_input`, the export passes, and the suite fails
     * on a vector that was never actually exercised.
     */
    agentKeysFile?: string;
  };
  expectSignatureCoverage?: SignatureCoverageAssertion;
  /** The verdict to compare; absent, a pass given trustAnchors reads `trusted`. */
  expectVerdict?: Verdict;
  /** Every signature algorithm the vector needs. A host that cannot compute one skips it. */
  requiresAlgorithms: string[];
  note?: string;
}

interface Manifest {
  vectors: ManifestVector[];
}

function loadJson<T>(relPath: string): T {
  return JSON.parse(readFileSync(join(CONFORMANCE_DIR, relPath), 'utf8')) as T;
}

const manifest = loadJson<Manifest>('manifest-export.json');
const exportVectors = manifest.vectors.filter((v) => v.kind === 'export');

describe('verify-core conformance corpus (export kind)', () => {
  it('every vector names the algorithms it needs', () => {
    for (const v of exportVectors) expect(Array.isArray(v.requiresAlgorithms) && v.requiresAlgorithms.length > 0, v.file).toBe(true);
  });

  it('manifest exists and carries export vectors', () => {
    expect(MANIFEST_PATH).toContain('manifest-export.json');
    expect(exportVectors.length).toBeGreaterThan(0);
  });

  for (const vector of exportVectors) {
    const label = `${vector.file} -> ${vector.expect}${vector.failureCode ? ` (${vector.failureCode})` : ''}`;
    // The one reason a vector is skipped: this host cannot compute an algorithm it names.
    const missing = vector.requiresAlgorithms.filter((name) => {
      const algorithm = algorithmByName(name);
      return algorithm === null || !runtimeCanCompute(algorithm);
    });
    it.skipIf(missing.length > 0)(label, () => {
      const exportData = loadJson<RecordAuditExportInput>(vector.file);

      const options: VerifyExportOptions = {};
      if (vector.options?.keysFile) {
        options.publicKeys = loadJson<Record<string, string>>(vector.options.keysFile);
      }
      if (vector.options?.requireKeyId) options.requireKeyId = vector.options.requireKeyId;
      if (vector.options?.requireSuppliedKeys) options.requireSuppliedKeys = true;
      if (vector.options?.trustAnchors) options.trustAnchors = vector.options.trustAnchors;
      if (vector.options?.agentKeysFile) {
        options.agentKeys = loadJson<AgentPublicKeyJwk[]>(vector.options.agentKeysFile);
      }

      const result = verifyAuditExport(exportData, options);

      expect(result.valid).toBe(vector.expect === 'pass');
      if (vector.expectVerdict !== undefined) expect(result.verdict).toBe(vector.expectVerdict);
      else if (vector.expect === 'pass' && vector.options?.trustAnchors) expect(result.verdict).toBe('trusted');

      if (vector.expect === 'fail') {
        expect(result.brokenAt).toBeDefined();
        expect(result.brokenAt?.code).toBe(vector.failureCode);
        if (vector.brokenAt !== undefined) {
          expect(result.brokenAt?.position).toBe(vector.brokenAt);
        }
      }

      if (vector.expectSignatureCoverage) {
        expect(result.signatureCoverage.signed).toBe(vector.expectSignatureCoverage.signed);
        expect(result.signatureCoverage.unsigned).toBe(vector.expectSignatureCoverage.unsigned);
        expect(result.signatureCoverage.skipped).toBe(vector.expectSignatureCoverage.skipped);
      }
    });
  }
});
