import { createHash, randomUUID, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { RecordAuditExportInput } from '../audit-export.js';
import type { AcknowledgedRewindInput } from '../anchors.js';
import { resignedUnder } from './export-fixtures.js';
import type { TestKey } from './key-statements-helpers.js';

/**
 * Anchor documents, checkpoint envelopes and RESTORE_EPOCH acknowledgements
 * built from envelopes the Server signed (a dump vector's checkpoint row and
 * its first platform-ops entry), edited and re-signed under test keys, in the
 * shapes the Server writes them.
 */

const DUMP = join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'dump');
const firstRow = (dir: string, file: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(DUMP, dir, file), 'utf8').split('\n').find((l) => l.trim() !== '') as string) as Record<string, unknown>;

const CHECKPOINT_ROW = firstRow('valid', 'vault_checkpoints.ndjson');
const PLATFORM_ROW = firstRow('valid-identity', 'audit_vault.ndjson');

export const PLATFORM_OPS = '00000000-0000-0000-0000-000000000000';

const COSE_ALG: Record<TestKey['alg'], { alg: number; digest: string | null }> = {
  Ed25519: { alg: -8, digest: null },
  ES256: { alg: -7, digest: 'sha256' },
  ES384: { alg: -35, digest: 'sha384' },
  ES512: { alg: -36, digest: 'sha512' },
  'ML-DSA-65': { alg: -49, digest: null },
  'ML-DSA-87': { alg: -50, digest: null },
};

const uuidBytes = (uuid: string): Uint8Array => Uint8Array.from(Buffer.from(uuid.replaceAll('-', ''), 'hex'));
const uuidDigest = (uuid: string): Uint8Array => Uint8Array.from(createHash('sha256').update(uuidBytes(uuid)).digest());

function decoded(row: Record<string, unknown>): { header: Map<number, unknown>; statement: Record<string, unknown> } {
  const [prot, , payload] = cborDecode(Buffer.from(row['cose_sign1'] as string, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
  return {
    header: cborDecode(prot, { useMaps: true }) as Map<number, unknown>,
    statement: cborDecode(payload, { useMaps: false }) as Record<string, unknown>,
  };
}

function signed(key: TestKey, header: Map<number, unknown>, statement: Record<string, unknown>): string {
  const { alg, digest } = COSE_ALG[key.alg];
  header.set(1, alg);
  const prot = cborEncode(header, rfc8949EncodeOptions);
  const payload = cborEncode(statement, rfc8949EncodeOptions);
  const tbs = cborEncode(['Signature1', prot, new Uint8Array(0), payload], rfc8949EncodeOptions);
  const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
  const sig = digest !== null ? sign(digest, tbs, { ...priv, dsaEncoding: 'ieee-p1363' }) : sign(null, tbs, priv);
  return Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, new Map(), payload, Uint8Array.from(sig)], rfc8949EncodeOptions))]).toString('base64');
}

export interface CheckpointSpec {
  chainKey: string;
  position: number;
  /** Hex payloadHash of the entry at `position`. */
  tip: string;
  iat: number;
  /** Signed kid in place of the key's (hex); `0000000000000000` is the unsigned kid. */
  kid?: string;
  count?: number;
}

/** A vault checkpoint envelope over `spec`, signed by `key`. */
export function checkpointEnvelope(key: TestKey, spec: CheckpointSpec): string {
  const { header, statement } = decoded(CHECKPOINT_ROW);
  header.set(4, Uint8Array.from(Buffer.from(spec.kid ?? key.kid, 'hex')));
  const cwt = header.get(15) as Map<number, unknown>;
  cwt.set(2, spec.chainKey);
  cwt.set(6, spec.iat);
  header.set(-65537, new Map<number, unknown>([[1, spec.position], [2, null]]));
  statement['subject'] = [{ name: 'record_id', digest: { sha256: uuidDigest(spec.chainKey) } }];
  statement['predicate'] = { count: spec.count ?? spec.position, range: { end: spec.position, start: 1 }, chain_tip_hash: `sha256:${spec.tip}` };
  return signed(key, header, statement);
}

/** An anchor document as the Server writes it to `vault-anchors/<instanceId>/<chainKey>/<P>.json`. */
export function anchorDocument(key: TestKey, spec: CheckpointSpec, instanceId = 'default'): Record<string, unknown> {
  return {
    version: 2,
    instanceId,
    recordId: spec.chainKey,
    chainPosition: spec.position,
    payloadHash: spec.tip,
    coseSign1: checkpointEnvelope(key, spec),
    signingKeyId: spec.kid ?? key.kid,
    anchoredAt: new Date(spec.iat * 1000 + 2000).toISOString(),
  };
}

export const objectKeyOf = (spec: CheckpointSpec, instanceId = 'default'): string => `vault-anchors/${instanceId}/${spec.chainKey}/${spec.position}.json`;

export interface Finding { recordId: string; lo: number; hi: number; finding: 'rewound' | 'missing_locally' | 'fork' }

export interface EpochSpec {
  /** Position on the platform-ops chain. */
  position: number;
  iat: number;
  coveredFindings: Finding[];
  /** Hex payloadHash of the platform-ops entry before it, or null. */
  previous?: string | null;
}

/** The signed payload of an acknowledgement RESTORE_EPOCH. */
export function epochPayload(spec: EpochSpec, acknowledgedBy: string): Record<string, unknown> {
  return {
    reason: 'rewind_acknowledged',
    detectedAt: new Date((spec.iat - 600) * 1000).toISOString(),
    evidence: { source: 'anchor_verify' },
    acknowledgedBy,
    scittTreeSizes: [],
    coveredFindings: spec.coveredFindings,
  };
}

/** A RESTORE_EPOCH entry envelope on the platform-ops chain acknowledging `spec.coveredFindings`, signed by `key`. */
export function restoreEpochEnvelope(key: TestKey, spec: EpochSpec, acknowledgedBy = randomUUID()): { coseSign1: string; payload: Record<string, unknown> } {
  const { header, statement } = decoded(PLATFORM_ROW);
  header.set(4, Uint8Array.from(Buffer.from(key.kid, 'hex')));
  const cwt = header.get(15) as Map<number, unknown>;
  cwt.set(6, spec.iat);
  (cwt.get(-65539) as Map<number, unknown>).set(1, uuidBytes(acknowledgedBy));
  header.set(-65537, new Map<number, unknown>([[1, spec.position], [2, spec.previous ? Uint8Array.from(Buffer.from(spec.previous, 'hex')) : null]]));
  const payload = epochPayload(spec, acknowledgedBy);
  statement['predicate'] = { payload, record_id: PLATFORM_OPS, entry_type: 'RESTORE_EPOCH' };
  return { coseSign1: signed(key, header, statement), payload };
}

/** One `checkpointEvidence.acknowledgedRewinds` item for `chainKey`, as the export lists it. */
export function acknowledgedRewind(key: TestKey, spec: EpochSpec, chainKey: string): AcknowledgedRewindInput {
  const { coseSign1 } = restoreEpochEnvelope(key, spec);
  return {
    entryId: randomUUID(),
    chainPosition: spec.position,
    createdAt: new Date(spec.iat * 1000 + 120).toISOString(),
    signingKeyId: key.kid,
    coseSign1,
    coveredRanges: spec.coveredFindings.filter((f) => f.recordId === chainKey).map((f) => ({ lo: f.lo, hi: f.hi, finding: f.finding })),
  };
}

/** The same acknowledgement as a bulk export page carries it: its ranges for the chains the page holds, each naming its chain. */
export function pageAcknowledgedRewind(key: TestKey, spec: EpochSpec, pageChainKeys: readonly string[]): AcknowledgedRewindInput {
  const item = acknowledgedRewind(key, spec, '');
  return { ...item, coveredRanges: spec.coveredFindings.filter((f) => pageChainKeys.includes(f.recordId)).map((f) => ({ recordId: f.recordId, lo: f.lo, hi: f.hi, finding: f.finding })) as never };
}

/** The corpus export's chain (3 entries) re-signed under `key`, with `key` its only published key and no window. */
export function exportUnder(key: TestKey): RecordAuditExportInput {
  const exp = resignedUnder(key);
  exp.exportMetadata.signingPublicKeys = { [key.kid]: key.publicKey };
  delete exp.exportMetadata.signingKeyWindows;
  delete exp.exportMetadata.signingKeyStatements;
  return exp;
}

/** `exportMetadata.checkpointEvidence.anchorsJudgedThroughIat` of the corpus export. */
export const JUDGED_THROUGH = 1796285503;
