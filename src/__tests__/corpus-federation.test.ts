import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  FederationKeyHistoryError,
  buildFederationKeyRegistry,
  checkFederationWire,
  extractFederationWire,
  verifyFederationAck,
  verifyFederationCoSign,
  type FederationAckInput,
  type FederationCoSignInput,
  type FederationKeyEntry,
} from '../federation-wire.js';
import { algorithmByName, runtimeCanCompute } from '../primitives.js';

/**
 * FEDERATION-kind conformance corpus runner: every vector of
 * testdata/conformance/manifest-federation.json, by the rules in the corpus's
 * own SPEC.md. The documents are Server output; a pass vector that fails, a
 * fail vector that passes, or a failure under another code fails the suite.
 */

const CONFORMANCE_DIR = join(import.meta.dirname, '..', '..', 'testdata', 'conformance');

interface Vector {
  file: string;
  kind: string;
  expect: 'pass' | 'fail';
  failureCode?: string;
  requiresAlgorithms: string[];
}

type Doc =
  | { subject: 'wire'; entryType: string; recordId: string; payload: Record<string, unknown>; keys: FederationKeyEntry[] }
  | { subject: 'key-history'; keys: FederationKeyEntry[]; expectKeys: Array<{ publicKey: string; activatedAt: string | null; retiredAt: string | null }> }
  | ({ subject: 'ack' } & FederationAckInput)
  | ({ subject: 'co-sign' } & FederationCoSignInput);

const loadJson = <T>(rel: string): T => JSON.parse(readFileSync(join(CONFORMANCE_DIR, rel), 'utf8')) as T;
const vectors = loadJson<{ vectors: Vector[] }>('manifest-federation.json').vectors;

/** The failure code a document reads, or null on a pass. */
function run(doc: Doc): { code: string | null; detail: string; keys?: unknown } {
  switch (doc.subject) {
    case 'wire': {
      const wire = extractFederationWire(doc.payload);
      if (wire === null || wire === 'malformed') return { code: 'CHAIN_FEDERATION_WIRE_INVALID', detail: 'the payload carries no sealed message' };
      const keys = doc.keys.length > 0 ? buildFederationKeyRegistry(doc.keys) : undefined;
      const out = checkFederationWire(doc.entryType, doc.recordId, doc.payload, wire, keys);
      if (out.outcome === 'invalid') return { code: 'CHAIN_FEDERATION_WIRE_INVALID', detail: out.detail };
      if (out.outcome === 'unsupported') return { code: 'UNSUPPORTED', detail: out.detail };
      // With keys supplied, a pass must be a checked signature, never a skipped one.
      if (keys !== undefined && (out.outcome !== 'ok' || !out.signatureChecked)) return { code: 'UNCHECKED', detail: 'the signature was not checked' };
      return { code: null, detail: '' };
    }
    case 'key-history': {
      try {
        const registry = buildFederationKeyRegistry(doc.keys);
        return { code: null, detail: '', keys: registry.get(doc.keys[0]!.hubId) };
      } catch (err) {
        if (err instanceof FederationKeyHistoryError) return { code: err.code, detail: err.message };
        throw err;
      }
    }
    case 'ack': {
      const out = verifyFederationAck(doc);
      return out.state === 'ok' ? { code: null, detail: '' } : { code: out.state === 'invalid' ? out.code : 'UNSUPPORTED', detail: out.detail };
    }
    case 'co-sign': {
      const out = verifyFederationCoSign(doc);
      return out.state === 'ok' ? { code: null, detail: '' } : { code: out.state === 'invalid' ? out.code : 'UNSUPPORTED', detail: out.detail };
    }
  }
}

describe('verify-core conformance corpus (federation kind)', () => {
  it('carries federation vectors of all four subjects, each naming its algorithms', () => {
    expect(vectors.length).toBeGreaterThan(0);
    const subjects = new Set(vectors.map((v) => loadJson<Doc>(v.file).subject));
    expect([...subjects].sort()).toEqual(['ack', 'co-sign', 'key-history', 'wire']);
    for (const v of vectors) expect(v.requiresAlgorithms.length, v.file).toBeGreaterThan(0);
  });

  for (const vector of vectors) {
    const missing = vector.requiresAlgorithms.filter((name) => {
      const algorithm = algorithmByName(name);
      return algorithm === null || !runtimeCanCompute(algorithm);
    });
    it.skipIf(missing.length > 0)(`${vector.file} -> ${vector.expect}${vector.failureCode ? ` (${vector.failureCode})` : ''}`, () => {
      const doc = loadJson<Doc>(vector.file);
      const result = run(doc);
      if (vector.expect === 'pass') {
        expect(result.detail).toBe('');
        expect(result.code).toBeNull();
        if (doc.subject === 'key-history') {
          // Exactly the expected keys, newest first, with those windows.
          expect(result.keys).toEqual(doc.expectKeys);
        }
      } else {
        expect(result.code).toBe(vector.failureCode);
      }
    });
  }
});
