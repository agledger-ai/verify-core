import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode as cborDecode } from 'cborg';
import type { BulkExportPage, ExportPageRow, SchemaChainExportPage } from '../export-pages.js';
import { load } from './export-fixtures.js';

/**
 * Walks of the two cross-record exports, as the Server serves them.
 *
 * `fixtures/live-4.0.0/` holds unmodified pages a Server 4.0.0 install served
 * on the batched signing cadence under an ML-DSA-87 vault key, walked from the
 * first page to the one whose nextCursor is null, and the
 * /v1/verification-keys document of that install:
 *
 * - `bulk-json`: GET /v1/audit-vault/export?limit=9&agentId=..., eight pages;
 * - `bulk-ndjson`: the same query with format=ndjson and limit=35, two pages;
 * - `bulk-from`: the same query from an instant inside one record's chain;
 * - `bulk-to`: the same query up to an instant inside one record's chain;
 * - `schema-json`: GET /v1/audit-vault/schema-chain/export?limit=3, three pages;
 * - `schema-ndjson`: the same chain with format=ndjson in one page;
 * - `schema-serverwide`: the Server-wide schema chain, which holds no entry.
 *
 * These pages were served before the Server stated a page's read time, so
 * they carry no `exportMetadata.exportDate` (nor `hasMore` on NDJSON): they
 * exercise the path for pages that state none, dated by the `exportDate`
 * option or, on the schema chain, by `evidenceReadAt`. The conformance corpus
 * (`testdata/conformance/bulk`, `schema-chain`) holds walks that carry it.
 *
 * The tests edit copies of these pages, never the files.
 */
const LIVE = join(import.meta.dirname, 'fixtures', 'live-4.0.0');

/** A walk's pages in order: parsed JSON pages, or each NDJSON page's text. */
export function livePages(walk: 'bulk-json' | 'bulk-from' | 'bulk-to'): BulkExportPage[];
export function livePages(walk: 'schema-json' | 'schema-serverwide'): SchemaChainExportPage[];
export function livePages(walk: 'bulk-ndjson' | 'schema-ndjson'): string[];
export function livePages(walk: string): unknown[] {
  const dir = join(LIVE, walk);
  return readdirSync(dir).sort().map((f) => {
    const text = readFileSync(join(dir, f), 'utf8');
    return f.endsWith('.json') ? JSON.parse(text) : text;
  });
}

/** The install's /v1/verification-keys document. */
export const liveKeys = (): { data: Array<{ keyId: string; publicKey: string; algorithm: string }> } =>
  JSON.parse(readFileSync(join(LIVE, 'verification-keys.json'), 'utf8')) as { data: Array<{ keyId: string; publicKey: string; algorithm: string }> };

/** The trust-anchor pin of the install's vault key. */
export function livePin(): string {
  const key = liveKeys().data[0];
  if (key === undefined) throw new Error('fixture: no verification key');
  return `sha256:${createHash('sha256').update(Buffer.from(key.publicKey, 'base64')).digest('hex')}`;
}

/** Every row of a walk, with the page it is on. */
export const rowsOf = <P extends { data: ExportPageRow[] }>(pages: P[]): Array<{ row: ExportPageRow; page: number }> =>
  pages.flatMap((p, i) => p.data.map((row) => ({ row, page: i })));

/** Recompute an envelope's hash after an edit, and relink the next entry of its chain. */
export function rehash<P extends { data: ExportPageRow[] }>(pages: P[], row: ExportPageRow): void {
  const hash = createHash('sha256').update(Buffer.from(row.coseSign1 as string, 'base64')).digest('hex');
  const next = rowsOf(pages).find((r) => r.row.recordId === row.recordId && r.row.chainPosition === (row.chainPosition as number) + 1);
  row.payloadHash = hash;
  if (next !== undefined) next.row.previousHash = hash;
}

/** A keyset cursor as the bulk export mints one: base64url JSON of the position and the query's scope. */
export const bulkCursor = (afterId: string, scope: Record<string, unknown>): string =>
  Buffer.from(JSON.stringify({ after_id: afterId, ...scope }), 'utf8').toString('base64url');

const DUMP = join(import.meta.dirname, 'fixtures', 'server-3.0.0', 'dump', 'valid');

/**
 * The row payload as the bulk export serves it: the vault row's payload with
 * `on_behalf_of` and `traceparent` taken from the signed predicate, where the
 * Server keeps them.
 */
function servedPayload(payload: Record<string, unknown>, coseSign1: string): Record<string, unknown> {
  const { on_behalf_of: _obo, traceparent: _tp, ...served } = payload;
  const [, , body] = cborDecode(Buffer.from(coseSign1, 'base64').subarray(1), { useMaps: true }) as [unknown, unknown, Uint8Array];
  const predicate = (cborDecode(body, { useMaps: false }) as { predicate?: Record<string, unknown> }).predicate ?? {};
  if (predicate['on_behalf_of'] !== undefined) served['on_behalf_of'] = predicate['on_behalf_of'];
  if (predicate['traceparent'] !== undefined) served['traceparent'] = predicate['traceparent'];
  return served;
}

const LABELS: Readonly<Record<string, string>> = { RECORD_CREATED: 'Record opened', RECORD_STATE_CHANGE: 'Record state transitioned' };

/**
 * One bulk export page built from the Server 3.0.0 vault dump in
 * `fixtures/server-3.0.0/dump/valid`, whose entries the Server signed under an
 * Ed25519 key: each vault row in the bulk export's row shape (its payload
 * carrying the signed `on_behalf_of` and `traceparent`, as served), the key
 * material of that Server's record export, and the page fields of a bulk
 * page that ends the walk. The FIPS tests read it, since a FIPS host refuses
 * Ed25519.
 */
export function ed25519BulkPage(): BulkExportPage {
  const rows = readFileSync(join(DUMP, 'audit_vault.ndjson'), 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as Record<string, unknown>);
  rows.sort((a, b) => String(a['id']).localeCompare(String(b['id'])));
  const meta = load('valid.json').exportMetadata;
  const guide = livePages('bulk-json')[0]!.verificationGuide;
  return {
    data: rows.map((r) => ({
      id: r['id'] as string,
      recordId: r['record_id'] as string,
      entryType: r['entry_type'] as string,
      humanReadableLabel: LABELS[r['entry_type'] as string] ?? (r['entry_type'] as string),
      payload: servedPayload(r['payload'] as Record<string, unknown>, r['cose_sign1'] as string),
      payloadHash: r['payload_hash'] as string,
      previousHash: r['previous_hash'] as string | null,
      chainPosition: r['chain_position'] as number,
      coseSign1: r['cose_sign1'] as string,
      signingKeyId: r['signing_key_id'] as string | null,
      actorId: r['actor_key_id'] as string | null,
      actorRole: r['actor_role'] as string | null,
      actorOwnerId: r['actor_owner_id'] as string | null,
      actorDisplayName: null,
      actorOwnerType: null,
      actorOidcIss: r['actor_oidc_iss'] as string | null,
      actorOidcSub: r['actor_oidc_sub'] as string | null,
      actorOidcSynthesized: r['actor_oidc_synthesized'] as boolean | null,
      coseSign1Decoded: true,
      createdAt: r['created_at'] as string,
    })),
    exportMetadata: {
      exportFormatVersion: meta.exportFormatVersion as string,
      canonicalization: meta.canonicalization as string,
      signingPublicKey: meta.signingPublicKey ?? null,
      signingPublicKeys: meta.signingPublicKeys as Record<string, string>,
      signingKeyWindows: meta.signingKeyWindows as NonNullable<BulkExportPage['exportMetadata']['signingKeyWindows']>,
      signingKeyStatements: meta.signingKeyStatements as NonNullable<BulkExportPage['exportMetadata']['signingKeyStatements']>,
      anchoredFrom: meta.anchoredFrom ?? null,
    },
    chainMetadata: { firstPosition: 1, lastPosition: 1, hashChainValid: true },
    ...(guide !== undefined ? { verificationGuide: guide } : {}),
    hasMore: false,
    nextCursor: null,
    heldBack: false,
    holdbackSeconds: 0,
    retryAfterSeconds: null,
    // An org admin's unfiltered first page at the default size, logged as a read.
    bulkExport: {
      exportBatchId: '01a24300-0000-7000-8000-000000000001',
      manifestId: '01a24300-0000-7000-8000-000000000002',
      recordCount: new Set(rows.map((r) => r['record_id'])).size,
      queryHash: queryHashOf({ agentId: null, cursor: null, from: null, limit: 100, recordId: null, to: null }),
    },
  };
}

/** The `queryHash` a bulk page's read manifest carries: sha256 of the RFC 8785 form of the query's filter. */
export function queryHashOf(filter: { agentId: string | null; cursor: string | null; from: string | null; limit: number; recordId: string | null; to: string | null }): string {
  const ordered = { agentId: filter.agentId, cursor: filter.cursor, from: filter.from, limit: filter.limit, recordId: filter.recordId, to: filter.to };
  return createHash('sha256').update(JSON.stringify(ordered), 'utf8').digest('hex');
}

/** The Ed25519 key's pin. */
export function ed25519Pin(): string {
  const key = Object.values(load('valid.json').exportMetadata.signingPublicKeys ?? {})[0];
  if (key === undefined) throw new Error('fixture: no key');
  return `sha256:${createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex')}`;
}
