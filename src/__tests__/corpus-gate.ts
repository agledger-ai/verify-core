import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * What the vendored conformance corpus holds, held to what this package's
 * runners know. The Server adds a kind by adding a manifest; a runner that
 * reads manifests by name would skip it without a word, so every manifest in
 * the corpus and every vector's `kind` must be one listed here, and each kind
 * is either run by a runner in this package or named as run elsewhere.
 */

/** Every kind SPEC.md defines, with the manifest that carries it. */
export const CORPUS_KINDS = {
  export: 'manifest-export.json',
  dump: 'manifest-dump.json',
  federation: 'manifest-federation.json',
  bulk: 'manifest-bulk.json',
  'schema-chain': 'manifest-schema-chain.json',
  anchor: 'manifest-anchor.json',
  attestation: 'manifest-attestation.json',
} as const;

export type CorpusKind = keyof typeof CORPUS_KINDS;

/**
 * What one package does with each kind: `run` (a runner here executes every
 * vector of it) or the reason another package runs it instead.
 */
export type KindCoverage = Record<CorpusKind, 'run' | { elsewhere: string }>;

/**
 * Every problem with the corpus at `dir` against `coverage`: a manifest file
 * that is not one of {@link CORPUS_KINDS}, a vector whose `kind` is not its
 * manifest's, and a kind the corpus holds that `coverage` neither runs nor
 * places elsewhere. Empty when every vector is accounted for.
 */
export function corpusGateProblems(dir: string, coverage: Readonly<Partial<KindCoverage>>): string[] {
  const problems: string[] = [];
  const byFile = new Map<string, CorpusKind>(Object.entries(CORPUS_KINDS).map(([kind, file]) => [file, kind as CorpusKind]));
  for (const name of readdirSync(dir).sort()) {
    if (!/^manifest.*\.json$/.test(name)) continue;
    const kind = byFile.get(name);
    if (kind === undefined) {
      problems.push(`${name}: a manifest no runner here knows. Add its kind to the corpus runners.`);
      continue;
    }
    if (coverage[kind] === undefined) problems.push(`${name}: kind ${kind} is neither run here nor placed elsewhere.`);
    const manifest = JSON.parse(readFileSync(join(dir, name), 'utf8')) as { vectors?: Array<{ file?: string; kind?: string }> };
    if (!Array.isArray(manifest.vectors) || manifest.vectors.length === 0) {
      problems.push(`${name}: holds no vectors.`);
      continue;
    }
    for (const v of manifest.vectors) {
      if (v.kind !== kind) problems.push(`${name}: vector ${String(v.file)} has kind ${JSON.stringify(v.kind)}, not ${JSON.stringify(kind)}.`);
    }
  }
  return problems;
}

/** The fields of `vector` that are not in `known`: a manifest field no runner asserts. */
export function unknownFields(vector: Record<string, unknown>, known: readonly string[]): string[] {
  return Object.keys(vector).filter((k) => !known.includes(k));
}
