import { createHash, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { OrgReadCheckpointInput, OrgReadDumpRow, OrgReadEntryInput, OrgReadProofInput } from '../read-log.js';
import { published } from './export-fixtures.js';
import { T0, makeKey, ms, statement, type Stored, type TestKey } from './key-statements-helpers.js';

/**
 * The read log as the API serves it, built from what a Server 3.0.0 wrote:
 * a dump vector's `org_admin_reads` rows and `org_admin_reads_checkpoints`
 * row, and its signing key with the genesis statement it signed, mapped to
 * the documents `GET /v1/audit/org-reads`, `GET .../checkpoints/{id}`,
 * `GET .../checkpoints/{id}/proof` and `GET /v1/verification-keys` serve.
 * The test-key variants decode those envelopes, edit them, and sign them
 * again in the Server's shapes.
 */

const DUMP = join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'dump');
const rows = (vector: string, file: string): Array<Record<string, unknown>> =>
  readFileSync(join(DUMP, vector, file), 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as Record<string, unknown>);

const PLATFORM_SENTINEL = '00000000-0000-0000-0000-000000000000';

/** A dump row as `GET /v1/audit/org-reads` serves it. */
export function entryOf(row: OrgReadDumpRow): OrgReadEntryInput {
  return {
    id: row.id,
    orgId: row.org_id,
    leafIndex: row.leaf_index,
    leafHash: row.leaf_hash,
    recordId: row.record_id,
    callerKeyId: row.caller_key_id === PLATFORM_SENTINEL ? null : row.caller_key_id,
    callerOidc: row.actor_oidc_iss != null && row.actor_oidc_sub != null ? { iss: row.actor_oidc_iss, sub: row.actor_oidc_sub } : null,
    filterApplied: row.filter_applied,
    readContext: row.read_context,
    exportBatchId: row.export_batch_id,
    readAt: row.read_at,
  };
}

/** A dump checkpoint row as `GET /v1/audit/org-reads/checkpoints/{id}` serves it. */
export function checkpointOf(row: Record<string, unknown>): OrgReadCheckpointInput {
  return {
    id: row['id'] as string,
    orgId: row['org_id'] as string,
    treeSize: row['tree_size'] as number,
    rootHash: row['root_hash'] as string,
    checkpointAt: row['checkpoint_at'] as string,
    logId: row['log_id'] as string,
    coseSign1Base64: row['cose_sign1'] as string,
    signingKeyId: (row['signing_key_id'] as string | null) ?? null,
    witnessSignature: (row['witness_signature'] as string | null) ?? null,
    witnessKeyId: (row['witness_key_id'] as string | null) ?? null,
    witnessCosignedAt: (row['witness_cosigned_at'] as string | null) ?? null,
  };
}

/** `GET .../checkpoints/{id}/proof?leaf=<m>` over these leaf hashes, built from RFC 9162 here. */
export function proofOf(leafHashes: readonly string[], m: number): OrgReadProofInput {
  const leaves = leafHashes.map((h) => Buffer.from(h, 'hex'));
  return {
    leafIndex: m,
    leafHash: leafHashes[m] as string,
    treeSize: leafHashes.length,
    rootHash: subtreeRoot(leaves).toString('hex'),
    path: pathOf(leaves, m).map((b) => b.toString('hex')),
  };
}

// The tree over leaf HASHES (the leaf level is already hashed).
function subtreeRoot(hashes: readonly Buffer[]): Buffer {
  if (hashes.length === 1) return hashes[0] as Buffer;
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  return createHash('sha256').update(Buffer.from([1])).update(subtreeRoot(hashes.slice(0, k))).update(subtreeRoot(hashes.slice(k))).digest();
}
function pathOf(hashes: readonly Buffer[], m: number): Buffer[] {
  if (hashes.length === 1) return [];
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  return m < k
    ? [...pathOf(hashes.slice(0, k), m), subtreeRoot(hashes.slice(k))]
    : [...pathOf(hashes.slice(k), m - k), subtreeRoot(hashes.slice(0, k))];
}

/** What a Server 3.0.0 served for one dump vector's read log, and its key document. */
export function serverReadLog(vector = 'valid'): {
  dumpRows: OrgReadDumpRow[];
  entries: OrgReadEntryInput[];
  checkpoints: OrgReadCheckpointInput[];
  keys: { data: Array<Record<string, unknown>>; keyStatementFormat: string };
  pin: string;
} {
  const dumpRows = rows(vector, 'org_admin_reads.ndjson') as unknown as OrgReadDumpRow[];
  const checkpoints = rows(vector, 'org_admin_reads_checkpoints.ndjson').map(checkpointOf);
  const statements = rows(vector, 'vault_key_statements.ndjson');
  const keyRows = rows(vector, 'vault_signing_keys.ndjson');
  const keys = {
    data: keyRows.map((k) => ({
      keyId: k['key_id'],
      publicKey: k['public_key'],
      algorithm: k['algorithm'],
      status: k['status'],
      activatedAt: k['activated_at'],
      retiredAt: k['retired_at'],
      statements: statements.filter((s) => s['subject_key_id'] === k['key_id']).map((s) => ({ kind: s['kind'], cose: s['statement'] })),
    })),
    keyStatementFormat: 'application/vnd.agledger.key-statement+cbor',
  };
  const genesis = statements.find((s) => s['kind'] === 'genesis');
  const root = keyRows.find((k) => k['key_id'] === genesis?.['subject_key_id']) as Record<string, unknown>;
  const pin = `sha256:${createHash('sha256').update(Buffer.from(root['public_key'] as string, 'base64')).digest('hex')}`;
  return { dumpRows, entries: dumpRows.map(entryOf), checkpoints, keys, pin };
}

// --- Re-signed under test keys ---

const COSE_ALG: Record<TestKey['alg'], { alg: number; digest: string | null }> = {
  Ed25519: { alg: -8, digest: null },
  ES256: { alg: -7, digest: 'sha256' },
  ES384: { alg: -35, digest: 'sha384' },
  ES512: { alg: -36, digest: 'sha512' },
  'ML-DSA-65': { alg: -49, digest: null },
  'ML-DSA-87': { alg: -50, digest: null },
};

function decoded(base64: string): { header: Map<number, unknown>; statement: Record<string, unknown> } {
  const [prot, , payload] = cborDecode(Buffer.from(base64, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
  return { header: cborDecode(prot, { useMaps: true }) as Map<number, unknown>, statement: cborDecode(payload, { useMaps: false }) as Record<string, unknown> };
}

/** Sign `header` over `statement` with `key`, kid set to `kid` (default the key's own). */
export function signedEnvelope(key: TestKey, header: Map<number, unknown>, statement: Record<string, unknown>, kid = key.kid): Buffer {
  const { alg, digest } = COSE_ALG[key.alg];
  header.set(1, alg);
  header.set(4, Uint8Array.from(Buffer.from(kid, 'hex')));
  const prot = cborEncode(header, rfc8949EncodeOptions);
  const payload = cborEncode(statement, rfc8949EncodeOptions);
  const tbs = cborEncode(['Signature1', prot, new Uint8Array(0), payload], rfc8949EncodeOptions);
  const priv = { key: Buffer.from(key.privateKey, 'base64'), format: 'der' as const, type: 'pkcs8' as const };
  const sig = digest !== null ? sign(digest, tbs, { ...priv, dsaEncoding: 'ieee-p1363' }) : sign(null, tbs, priv);
  return Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, new Map(), payload, Uint8Array.from(sig)], rfc8949EncodeOptions))]);
}

const uuidBytes = (uuid: string): Buffer => Buffer.from(uuid.replaceAll('-', ''), 'hex');
const leafHashOf = (envelope: Uint8Array): string => createHash('sha256').update(Buffer.from([0])).update(envelope).digest('hex');

const REAL = serverReadLog();
export const ORG = REAL.checkpoints[0]!.orgId;
/** The real checkpoint's time: 2026-12-03, after T0. */
export const CHECKPOINT_AT = REAL.checkpoints[0]!.checkpointAt;

/**
 * `n` read-log leaves signed by `key`, written the way the Server writes them
 * (the real leaf envelope with position, previous hash, record and time
 * set), as dump rows.
 */
export function leavesUnder(key: TestKey, n: number, shiftSeconds = 0): OrgReadDumpRow[] {
  const template = REAL.dumpRows[0]!;
  const out: OrgReadDumpRow[] = [];
  let prev: string | null = null;
  for (let i = 0; i < n; i++) {
    const { header, statement } = decoded(template.cose_sign1);
    const recordId = `13c0d09f-e5f4-4543-9481-${String(i).padStart(12, '0')}`;
    const readAt = new Date(Date.parse(template.read_at) + (i + shiftSeconds) * 1000).toISOString();
    const cwt = header.get(15) as Map<number, unknown>;
    cwt.set(2, recordId);
    cwt.set(6, Math.floor(Date.parse(readAt) / 1000));
    header.set(-65537, new Map<number, unknown>([[1, i + 1], [2, prev === null ? null : Uint8Array.from(Buffer.from(prev, 'hex'))]]));
    statement['subject'] = [{ name: 'record_id', digest: { sha256: Uint8Array.from(createHash('sha256').update(uuidBytes(recordId)).digest()) } }];
    (statement['predicate'] as Record<string, unknown>)['record_id'] = recordId;
    const envelope = signedEnvelope(key, header, statement);
    const hash = leafHashOf(envelope);
    out.push({ ...template, id: `08e2bd16-dab9-48b0-a0b4-${String(i).padStart(12, '0')}`, record_id: recordId, read_at: readAt, leaf_index: i, leaf_hash: hash, cose_sign1: envelope.toString('base64') });
    prev = hash;
  }
  return out;
}

/**
 * `row` as an agent reader's leaf: the signed actor is the agent's key with
 * the agent as its owner, the way the Server signs a read by a permit's
 * approver. The row keeps its org.
 */
export function agentReaderLeaf(key: TestKey, row: OrgReadDumpRow, agentId: string): OrgReadDumpRow {
  const { header, statement } = decoded(row.cose_sign1);
  const actor = (header.get(15) as Map<number, unknown>).get(-65539) as Map<number, unknown>;
  actor.set(2, 'agent');
  actor.set(3, Uint8Array.from(uuidBytes(agentId)));
  const envelope = signedEnvelope(key, header, statement);
  return { ...row, leaf_hash: leafHashOf(envelope), cose_sign1: envelope.toString('base64') };
}

export interface CheckpointSpec {
  treeSize: number;
  rootHash: string;
  /** Signed iat in seconds; default the real checkpoint's. */
  iat?: number;
  /** The kid to sign, default the key's own. */
  kid?: string;
  id?: string;
}

/** A tree head over `spec`, signed by `key`, as the Server writes one. */
export function checkpointUnder(key: TestKey, spec: CheckpointSpec): OrgReadCheckpointInput {
  const real = REAL.checkpoints[0]!;
  const { header, statement } = decoded(real.coseSign1Base64);
  const iat = spec.iat ?? Math.floor(Date.parse(real.checkpointAt) / 1000);
  const cwt = header.get(15) as Map<number, unknown>;
  cwt.set(6, iat);
  header.set(-65537, new Map<number, unknown>([[1, spec.treeSize], [2, null]]));
  statement['subject'] = [{ name: 'org_admin_reads_root', digest: { sha256: Uint8Array.from(Buffer.from(spec.rootHash, 'hex')) } }];
  statement['predicate'] = { count: spec.treeSize, range: { end: spec.treeSize > 0 ? spec.treeSize - 1 : 0, start: 0 }, chain_tip_hash: `sha256:${spec.rootHash}` };
  const envelope = signedEnvelope(key, header, statement, spec.kid ?? key.kid);
  return {
    ...real,
    id: spec.id ?? real.id,
    treeSize: spec.treeSize,
    rootHash: spec.rootHash,
    checkpointAt: new Date(iat * 1000 + 645).toISOString(),
    coseSign1Base64: envelope.toString('base64'),
    signingKeyId: spec.kid ?? key.kid,
  };
}

/** A /v1/verification-keys document for keys admitted by these statements. */
export function keyDocument(entries: Array<{ key: TestKey; activatedAt: string; retiredAt?: string | null; statements: Stored[] }>): { data: Array<Record<string, unknown>> } {
  return {
    data: entries.map((e) => ({
      keyId: e.key.kid,
      publicKey: e.key.publicKey,
      algorithm: e.key.alg,
      status: e.retiredAt ? 'retired' : 'active',
      activatedAt: ms(e.activatedAt),
      retiredAt: e.retiredAt ? ms(e.retiredAt) : null,
      statements: e.statements.map((s) => published(s)),
    })),
  };
}

/** A log of `n` leaves under a fresh key `alg`, its tree head, its key document and pin. */
export function testLog(n = 5, alg: TestKey['alg'] = 'Ed25519'): {
  key: TestKey;
  rows: OrgReadDumpRow[];
  entries: OrgReadEntryInput[];
  checkpoint: OrgReadCheckpointInput;
  keys: { data: Array<Record<string, unknown>> };
  pin: string;
  hashes: string[];
} {
  const key = makeKey(alg);
  const genesis = statement('genesis', key, { signers: [key], activatedAt: T0 });
  const rows = leavesUnder(key, n);
  const hashes = rows.map((r) => r.leaf_hash);
  const root = n === 0 ? createHash('sha256').digest('hex') : subtreeRoot(hashes.map((h) => Buffer.from(h, 'hex'))).toString('hex');
  return {
    key,
    rows,
    entries: rows.map(entryOf),
    checkpoint: checkpointUnder(key, { treeSize: n, rootHash: root }),
    keys: keyDocument([{ key, activatedAt: T0, statements: [genesis] }]),
    pin: `sha256:${key.digest}`,
    hashes,
  };
}

/** The tree root over leaf hashes, from RFC 9162 here. */
export function rootOf(hashes: readonly string[]): string {
  return hashes.length === 0 ? createHash('sha256').digest('hex') : subtreeRoot(hashes.map((h) => Buffer.from(h, 'hex'))).toString('hex');
}
