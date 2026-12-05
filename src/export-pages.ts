/**
 * The pages of a cross-record export walk, read and held to each other: the
 * bulk export (`GET /v1/audit-vault/export`) and the schema-chain export
 * (`GET /v1/audit-vault/schema-chain/export`). Both are paged, both come as a
 * JSON document or as NDJSON (a `kind: 'metadata'` line, then one
 * `kind: 'entry'` line per entry), and both carry the same flat entry rows
 * and the same key material on every page.
 *
 * This module turns the input into pages, merges what every page carries
 * (keys, key statements, batch heads, history seals) into one set, reporting
 * bytes that differ under one id as EXPORT_PAGE_CONFLICT, and turns each
 * chain's rows into the record-export document `verifyAuditExport` reads.
 * The two readers (`bulk-export.ts`, `schema-chain-export.ts`) hold the walk
 * to its own rules and judge the chains.
 */
import type { AcknowledgedRewindInput } from './anchors.js';
import type { AuditExportEntryInput, RecordAuditExportInput, SigningKeyWindow, VerdictCap, VerifyExportOptions, VerifyExportResult } from './audit-export.js';
import { auditVaultExportKind, capVerdict } from './audit-export.js';
import { BATCH_PENDING_GRACE_SECONDS } from './batch.js';
import type { CheckpointEvidenceInput } from './export-evidence.js';
import type { FailureCode } from './failures.js';
import { decodeSignedClaim } from './claim.js';
import { rfc3339Ms } from './instant.js';
import type { KeyTrustReport, PublishedKeyStatement, Verdict } from './key-statements.js';
import { deepEqual, runtimeBelowFloor, type RuntimeBelowFloor, type Uncomputable } from './primitives.js';
import type { WalkAnchorsReport } from './walk-anchors.js';
import type { ChainHeldTo } from './walk-checkpoints.js';

/** One entry row of a bulk or schema-chain export page (`data[]`, or an NDJSON `kind: 'entry'` line). */
export interface ExportPageRow {
  /** The vault row id (UUIDv7). The bulk export is ordered by it. */
  id?: string;
  /** The record whose chain the entry is on; null on a schema-chain entry. */
  recordId?: string | null;
  entryType?: string;
  /** Unsigned display projection. */
  humanReadableLabel?: string;
  /** The entry's readable payload, with `on_behalf_of` and `traceparent` restored from the signed envelope. */
  payload?: Record<string, unknown>;
  payloadHash?: string;
  previousHash?: string | null;
  chainPosition?: number;
  /** Base64 canonical COSE_Sign1 envelope. */
  coseSign1?: string;
  signingKeyId?: string | null;
  actorId?: string | null;
  actorRole?: string | null;
  actorOwnerId?: string | null;
  /** Unsigned display projection. */
  actorDisplayName?: string | null;
  /** Unsigned display projection. */
  actorOwnerType?: string | null;
  actorOidcIss?: string | null;
  actorOidcSub?: string | null;
  actorOidcSynthesized?: boolean | null;
  /** The Server's own decode result. Never read as one. */
  coseSign1Decoded?: boolean;
  /** The entry's batch inclusion proof, on the batched signing cadence. */
  batch?: { batchId: string; leafIndex: number; treeSize: number; auditPath: string[] } | null;
  createdAt?: string;
}

/** The `exportMetadata` of a bulk or schema-chain page (on NDJSON, the metadata line's own fields). */
export interface ExportPageMetadata {
  /**
   * The instant the Server read this page (RFC 3339), taken after its
   * entries and their batch proofs: a batched row served on the page without
   * a proof was waiting for its head at that instant. Pages from a Server
   * before 4.0.0 carry none.
   */
  exportDate?: string;
  exportFormatVersion?: string;
  canonicalization?: string;
  signingPublicKey?: string | null;
  signingPublicKeys?: Record<string, string>;
  signingKeyWindows?: Record<string, SigningKeyWindow>;
  signingKeyStatements?: Record<string, PublishedKeyStatement[]>;
  anchoredFrom?: string | null;
  /** The batch heads this page's proofs name. */
  batchHeads?: Array<{ id: string; signingKeyId: string; coseSign1: string; createdAt: string }>;
  /** On a schema-chain page: every history seal, each with this chain's proof. */
  historySeals?: RecordAuditExportInput['exportMetadata']['historySeals'];
  /**
   * The `cursor` the request for this page sent, verbatim: null on the first
   * page of a walk, and page N+1's equals page N's `nextCursor`. Unsigned.
   * Pages from a Server before 4.0.0 carry none.
   */
  cursor?: string | null;
  /**
   * On a bulk page: the acknowledgements of lost history naming a chain the
   * page holds an entry of, as a record export's
   * `checkpointEvidence.acknowledgedRewinds` lists them. Each is verified
   * from its own envelope.
   */
  acknowledgedRewinds?: AcknowledgedRewindInput[];
}

/** One page of `GET /v1/audit-vault/export`, as JSON. An NDJSON page is read into this shape; its metadata line carries `hasMore` on a 4.0.0 Server. */
export interface BulkExportPage {
  data: ExportPageRow[];
  exportMetadata: ExportPageMetadata;
  /** About this page only. `hashChainValid` is the Server's own check of adjacent rows, never read as a verdict. */
  chainMetadata: { firstPosition: number | null; lastPosition: number | null; hashChainValid?: boolean };
  verificationGuide?: { unsignedFields?: string[] };
  hasMore?: boolean;
  nextCursor: string | null;
  /** True when entries above the Server's visibility ceiling were not yet readable. */
  heldBack?: boolean;
  holdbackSeconds?: number;
  retryAfterSeconds?: number | null;
  /**
   * The read-transparency manifest the page was logged under (an org admin's
   * read). `queryHash` is the sha256 of the RFC 8785 form of the query's
   * filter `{ agentId, cursor, from, limit, recordId, to }`.
   */
  bulkExport?: { exportBatchId?: string; manifestId?: string; recordCount?: number; queryHash?: string };
  /** The same, one per org whose records the page read, under a platform key. */
  bulkExports?: Array<{ orgId?: string; exportBatchId?: string; manifestId?: string; recordCount?: number; queryHash?: string }>;
}

/** One page of `GET /v1/audit-vault/schema-chain/export`, as JSON. An NDJSON page is read into this shape. */
export interface SchemaChainExportPage {
  data: ExportPageRow[];
  exportMetadata: ExportPageMetadata;
  chainMetadata: {
    chain: 'schema';
    /** The org whose chain this is; null for the Server-wide chain. Unsigned: held to the org id each entry signs. */
    orgId: string | null;
    /** The uuid the chain's checkpoints and batch leaves are filed under, derived from `orgId`. */
    checkpointKey: string;
    firstPosition: number | null;
    lastPosition: number | null;
    /** The chain's length as this page read it. */
    totalEntries?: number;
    /** Position of the chain's latest signed checkpoint, or null. */
    expectedEntries?: number | null;
    checkpointEvidence?: CheckpointEvidenceInput | null;
    /** The Server's own verdict on the whole chain, on the first page; never read as one. */
    chainIntegrity?: boolean | null;
    chainIntegrityReason?: string | null;
    brokenAtPosition?: number | null;
  };
  verificationGuide?: { unsignedFields?: string[] };
  /** The chain's length when the walk began, carried page to page. */
  total?: number;
  hasMore?: boolean;
  nextCursor: string | null;
}

/**
 * A walk as a caller holds it: its pages in order, each a parsed JSON page or
 * the NDJSON text of one or more pages; or one page; or the NDJSON text of a
 * whole walk.
 */
export type ExportWalkInput<P> = P | string | ReadonlyArray<P | string>;

/** A finding on the pages themselves rather than on one chain. `page` is 1-based; 0 when it concerns no single page. */
export interface ExportWalkFinding {
  code: FailureCode;
  page: number;
  detail: string;
}

/**
 * What the pages establish about the walk. A page from Server 4.0.0 states
 * the cursor it was requested with (`exportMetadata.cursor`) and the one it
 * ends at, so a page missing before or between the pages given shows as a
 * break in that link. The cursors are unsigned: they catch a lost or
 * misordered page, not a rewritten one. Pages that state no cursor (a Server
 * before 4.0.0) show a missing page only where a chain does (a chain whose
 * first entry held is above position 1 on a walk with no `from` bound). The chains a bulk walk holds are the ones these pages hold;
 * `VerifyBulkExportResult.chainSet` says whether that set was held to
 * anything signed.
 */
export interface ExportWalkReport {
  pages: number;
  /** Entries the walk holds, duplicates removed. */
  entries: number;
  /**
   * The last page carries a null nextCursor (and is not held back), and
   * nothing in the pages shows they are not one walk up to it: the first
   * page was requested with no cursor and each later one with the
   * nextCursor of the page before it (where the pages state it), no page
   * overlaps another, each page's nextCursor resumes after its own last
   * entry, and no chain starts above position 1 on a walk with no `from`
   * bound. A walk for which this is false reads at best `unanchored`.
   */
  endsAtNullCursor: boolean;
  /** Each reason `endsAtNullCursor` is false. */
  incomplete: string[];
  /**
   * For each page in walk order, its index among the pages as given (0-based,
   * counting each page a string or array holds). Pages that all state their
   * `cursor` are put in walk order by it: the one requested with none first,
   * then each requested with the nextCursor of the one before. Otherwise they
   * are put in walk order by what they hold: a bulk page by its first entry's id, a
   * schema-chain page by its first entry's position; a page with no entry
   * right after the page whose nextCursor it carries (a held-back page hands
   * back the cursor it was sent), and one with a null nextCursor last.
   */
  order: number[];
  /** What was not checked about the walk, and why. */
  notes: string[];
  /**
   * Which pages state the cursor they were requested with
   * (`exportMetadata.cursor`, Server 4.0.0): `all`, `some` (itself a reason
   * in `incomplete`), or `none` (a Server before 4.0.0), where a page missing
   * between two given pages shows only where something signed names what it
   * held.
   */
  cursors: 'all' | 'some' | 'none';
}

/**
 * Where a page's read time came from. `pages`: the page's own
 * `exportMetadata.exportDate`. `option`: the caller's `exportDate`, for a page
 * that states none. `checkpoint_evidence`: on a schema-chain page that states
 * neither, the latest `chainMetadata.checkpointEvidence.evidenceReadAt` the
 * pages state.
 */
export type ReadTimeSource = 'pages' | 'option' | 'checkpoint_evidence';

/**
 * How batched entries with no inclusion proof were dated. Each row is judged
 * against the read time of the page it was served on: the page's own
 * `exportMetadata.exportDate`; for a page that states none (a Server before
 * 4.0.0), the caller's `exportDate`; on a schema-chain page that states
 * neither, the latest `evidenceReadAt` the pages state.
 */
export interface ExportReadTime {
  /** The latest read time of any page, which anchors are judged through; null when no page was dated. */
  exportDate: string | null;
  /** Where the pages' read times came from: one source, `mixed` when pages were dated from different ones, null when none was. */
  source: ReadTimeSource | 'mixed' | null;
  /** The same, for each chain, over the pages its rows were served on. */
  chains: Array<{ chainKey: string; exportDate: string | null; source: ReadTimeSource | 'mixed' | null }>;
  /** Batched entries with no proof that failed BATCH_UNATTESTED because nothing dated the page they were on. */
  undated: Array<{ chainKey: string; position: number }>;
  /** What resolves `undated`, when it is not empty. */
  detail: string | null;
}

/** One page's read time and where it came from; both null when nothing dates the page. */
export interface PageReadTime {
  exportDate: string | null;
  source: ReadTimeSource | null;
}

/**
 * Each page's read time: its own `exportMetadata.exportDate`, else
 * `option`, else `fallback` (with `fallbackSource`). A page whose
 * `exportDate` is present and not an RFC 3339 instant states none, and
 * `notes` says so.
 */
export function pageReadTimes(
  pages: ReadonlyArray<{ exportMetadata: ExportPageMetadata }>,
  option: string | undefined,
  notes: string[],
  fallback: { exportDate: string; source: ReadTimeSource } | null = null,
): PageReadTime[] {
  return pages.map((page, i) => {
    const own: unknown = page.exportMetadata.exportDate;
    if (typeof own === 'string' && !Number.isNaN(rfc3339Ms(own))) return { exportDate: own, source: 'pages' };
    if (own !== undefined && own !== null) notes.push(`Page ${i + 1}'s exportMetadata.exportDate ${JSON.stringify(own)} is not an RFC 3339 instant, so the page was read as stating no read time.`);
    if (option !== undefined) return { exportDate: option, source: 'option' };
    return fallback !== null ? { exportDate: fallback.exportDate, source: fallback.source } : { exportDate: null, source: null };
  });
}

/** The latest of some page read times, and where the read times came from. */
export function latestReadTime(times: ReadonlyArray<PageReadTime>): { exportDate: string | null; source: ReadTimeSource | 'mixed' | null; latestSource: ReadTimeSource | null } {
  let latest: { exportDate: string; source: ReadTimeSource } | null = null;
  const sources = new Set<ReadTimeSource>();
  for (const t of times) {
    if (t.exportDate === null || t.source === null) continue;
    sources.add(t.source);
    if (latest === null || rfc3339Ms(t.exportDate) > rfc3339Ms(latest.exportDate)) latest = { exportDate: t.exportDate, source: t.source };
  }
  return {
    exportDate: latest?.exportDate ?? null,
    source: sources.size === 0 ? null : sources.size === 1 ? [...sources][0] ?? null : 'mixed',
    latestSource: latest?.source ?? null,
  };
}

/** One chain the walk holds, and its verdict. */
export interface ExportChainResult {
  /** The record id the chain is filed under (bulk), or the schema chain's checkpoint key. */
  chainKey: string;
  chain: 'record' | 'platform-ops' | 'schema';
  /** Lowest and highest chain position the walk holds for it. */
  firstPosition: number;
  lastPosition: number;
  /** `whole`: from position 1, in a walk read to its end. `slice`: a run of positions inside a chain whose start or tip the walk does not establish. */
  extent: 'whole' | 'slice';
  /** Why the chain is read as a slice. */
  sliceReason?: string;
  /**
   * The last position the walk holds of the chain, and what holds it there:
   * the page content, or a listed signed checkpoint (`checkpoints`) of that
   * position. A chain the walk holds from position 1 to a position such a
   * checkpoint signs is `whole` through that position.
   */
  heldTo: ChainHeldTo;
  /**
   * The verification, as `verifyAuditExport` reads a record export of these
   * entries. On a slice, a verdict that would read `trusted` reads
   * `unanchored`: the run is not held to the chain's first entry or its tip.
   */
  result: VerifyExportResult;
}

/** What `verifyBulkExport` and `verifySchemaChainExport` share. */
export interface ExportWalkResultBase {
  /**
   * The worst chain verdict (`failed`, then `unverifiable`, then
   * `unanchored`, then `trusted`), or `failed` on a finding on the pages.
   * Null when the walk holds no entry: nothing was verified.
   */
  verdict: Verdict | null;
  /** The walk holds no entry. */
  empty: boolean;
  /** Every chain valid and no finding on the pages. False on an empty walk. */
  valid: boolean;
  totalEntries: number;
  verifiedEntries: number;
  walk: ExportWalkReport;
  chains: ExportChainResult[];
  /** Findings on the pages themselves (EXPORT_PAGE_CONFLICT and the like). */
  findings: ExportWalkFinding[];
  /** The first failure: a finding on the pages, else the first failed chain's `brokenAt`. */
  brokenAt?: { chainKey: string | null; position: number; code: FailureCode; detail?: string };
  /**
   * The key-anchoring report of the chain that set the verdict (of a chain
   * whose signatures the walk anchored, when that chain verified none of its
   * own), or null on an empty walk.
   */
  keyTrust: KeyTrustReport | null;
  /** The checks that could not be computed, over the whole walk. */
  uncomputable: Uncomputable;
  readTime: ExportReadTime;
  /** The anchor documents given (`anchorDocuments`) against the walk's chains. */
  anchors: WalkAnchorsReport;
  /**
   * Fields of the rows that nothing signs: the per-entry display projections
   * the pages list (`verificationGuide.unsignedFields`), and on a
   * schema-chain walk the payload keys of the rows the signed statement does
   * not carry (as `payload.<key>`).
   */
  unsignedProjectionFields: string[];
  /**
   * Each reason the walk reads at best `unanchored` although nothing failed
   * (`VerdictCapReason`), the walk's own and those of its chains, each once.
   */
  capped: VerdictCap[];
  /** Present only when the running Node.js is older than `NODE_FLOOR`; see `VerifyExportResult.runtime`. */
  runtime?: RuntimeBelowFloor;
}

/** One page as read, with where it came from. */
export interface ReadPage<P> {
  page: P;
  format: 'json' | 'ndjson';
  /** Its index among the pages as given. */
  given: number;
}

const PAGE_LEVEL_KEYS = new Set(['kind', 'chainMetadata', 'verificationGuide', 'nextCursor', 'heldBack', 'holdbackSeconds', 'retryAfterSeconds', 'hasMore', 'total', 'bulkExport', 'bulkExports']);

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** One NDJSON page: its metadata line and the entry lines after it, in the JSON page's shape. */
function pageFromNdjson(metadata: Record<string, unknown>, rows: Array<Record<string, unknown>>): Record<string, unknown> {
  const page: Record<string, unknown> = {};
  const exportMetadata: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (key === 'kind') continue;
    if (PAGE_LEVEL_KEYS.has(key)) page[key] = value;
    else exportMetadata[key] = value;
  }
  page['exportMetadata'] = exportMetadata;
  page['data'] = rows.map(({ kind: _kind, ...row }) => row);
  return page;
}

/** The pages in NDJSON text: each `kind: 'metadata'` line opens one, and the entry lines after it are its rows. */
function ndjsonPages(text: string, fn: string): Array<Record<string, unknown>> {
  const pages: Array<Record<string, unknown>> = [];
  let metadata: Record<string, unknown> | null = null;
  let rows: Array<Record<string, unknown>> = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.trim() === '') return;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch (err) {
      throw new TypeError(`${fn}: NDJSON line ${i + 1} is not JSON (${(err as Error).message}).`, { cause: err });
    }
    if (!isRecord(value) || (value['kind'] !== 'metadata' && value['kind'] !== 'entry')) {
      throw new TypeError(`${fn}: NDJSON line ${i + 1} is neither a kind:"metadata" line nor a kind:"entry" line.`);
    }
    if (value['kind'] === 'metadata') {
      if (metadata !== null) pages.push(pageFromNdjson(metadata, rows));
      metadata = value;
      rows = [];
    } else {
      if (metadata === null) throw new TypeError(`${fn}: NDJSON line ${i + 1} is an entry before any kind:"metadata" line; each page starts with its metadata line.`);
      rows.push(value);
    }
  });
  if (metadata !== null) pages.push(pageFromNdjson(metadata, rows));
  return pages;
}

/** The pages one string holds: a JSON page, a JSON array of pages, or NDJSON. */
function pagesOfText(text: string, fn: string): Array<Omit<ReadPage<Record<string, unknown>>, 'given'>> {
  let whole: unknown;
  try {
    whole = JSON.parse(text);
  } catch {
    whole = undefined;
  }
  if (Array.isArray(whole)) return whole.map((p) => ({ page: p as Record<string, unknown>, format: 'json' as const }));
  if (isRecord(whole) && whole['kind'] !== 'metadata') return [{ page: whole, format: 'json' }];
  return ndjsonPages(text, fn).map((page) => ({ page, format: 'ndjson' as const }));
}

/**
 * The input as pages, each checked to be a page of `kind`. Throws
 * `TypeError` on anything that is not one: a malformed NDJSON line, a page
 * without `data`, `exportMetadata` or `chainMetadata`, or a page of the
 * other export.
 */
export function readPages<P>(input: unknown, kind: 'bulk' | 'schema-chain', fn: string): Array<ReadPage<P>> {
  const parts: unknown[] = Array.isArray(input) ? input : [input];
  const pages: Array<Omit<ReadPage<Record<string, unknown>>, 'given'>> = [];
  for (const part of parts) {
    if (typeof part === 'string') pages.push(...pagesOfText(part, fn));
    else pages.push({ page: part as Record<string, unknown>, format: 'json' });
  }
  const other = kind === 'bulk' ? 'verifySchemaChainExport' : 'verifyBulkExport';
  pages.forEach(({ page }, i) => {
    const what = `${fn}: page ${i + 1}`;
    if (!isRecord(page) || !Array.isArray(page['data']) || !isRecord(page['exportMetadata']) || !isRecord(page['chainMetadata'])) {
      throw new TypeError(`${what} is not an export page: { data: [...], exportMetadata: {...}, chainMetadata: {...}, nextCursor }, or its NDJSON form.`);
    }
    const found = auditVaultExportKind(page);
    if (found !== kind) {
      throw new TypeError(found === null
        ? `${what} is not a page of ${kind === 'bulk' ? 'GET /v1/audit-vault/export' : 'GET /v1/audit-vault/schema-chain/export'}.`
        : `${what} is a page of ${found === 'bulk' ? 'GET /v1/audit-vault/export' : 'GET /v1/audit-vault/schema-chain/export'}; ${other} reads it.`);
    }
    page['data'].forEach((row, j) => {
      if (!isRecord(row)) throw new TypeError(`${what}: data[${j}] is not an object.`);
    });
  });
  const order = walkOrder(pages.map((p) => p.page), kind);
  return order.map((i) => ({ ...pages[i], given: i })) as unknown as Array<ReadPage<P>>;
}

/**
 * The walk order of some pages, as indexes into them: by first entry (the
 * bulk export serves rows in ascending entry id, the schema-chain export in
 * ascending position), a page with no entry right after the page whose
 * nextCursor it carries, and a page with no entry and a null nextCursor
 * last. Ties keep the order given. The cursor is compared as a whole string,
 * never decoded.
 */
export function walkOrder(pages: ReadonlyArray<Record<string, unknown>>, kind: 'bulk' | 'schema-chain'): number[] {
  const byCursor = cursorOrder(pages);
  if (byCursor !== null) return byCursor;
  const firstOf = (page: Record<string, unknown>): string | number | null => {
    const data = page['data'];
    const row: unknown = Array.isArray(data) ? data[0] : undefined;
    if (!isRecord(row)) return null;
    if (kind === 'bulk') return typeof row['id'] === 'string' ? row['id'].toLowerCase() : null;
    return Number.isSafeInteger(row['chainPosition']) ? row['chainPosition'] as number : null;
  };
  const withRows: number[] = [];
  const empty: number[] = [];
  pages.forEach((p, i) => (firstOf(p) !== null ? withRows : empty).push(i));
  withRows.sort((a, b) => {
    const x = firstOf(pages[a]) as string | number;
    const y = firstOf(pages[b]) as string | number;
    return x === y ? a - b : x < y ? -1 : 1;
  });
  const out = [...withRows];
  const trailing: number[] = [];
  for (const i of empty) {
    const cursor = pages[i]['nextCursor'];
    if (typeof cursor !== 'string' || cursor === '') {
      trailing.push(i);
      continue;
    }
    const after = out.findLastIndex((j) => pages[j]['nextCursor'] === cursor);
    if (after === -1) trailing.unshift(i);
    else out.splice(after + 1, 0, i);
  }
  return [...out, ...trailing];
}

/** The cursor a page states it was requested with: a string, null, or undefined when it states none. */
export function requestCursor(page: Record<string, unknown>): string | null | undefined {
  const meta = page['exportMetadata'];
  if (meta === null || typeof meta !== 'object' || Array.isArray(meta) || !('cursor' in meta)) return undefined;
  const cursor = (meta as Record<string, unknown>)['cursor'];
  return typeof cursor === 'string' && cursor !== '' ? cursor : cursor === null ? null : undefined;
}

/**
 * The walk order the pages' cursors give, when every page states the cursor
 * it was requested with and they link from the one requested with none,
 * each page's nextCursor naming the next page's cursor, through every page.
 * Null when they do not, so the order falls back to what the pages hold and
 * the break is reported by {@link cursorLinkReasons}.
 */
function cursorOrder(pages: ReadonlyArray<Record<string, unknown>>): number[] | null {
  const cursors = pages.map(requestCursor);
  if (pages.length === 0 || cursors.some((c) => c === undefined)) return null;
  const start = cursors.indexOf(null);
  if (start === -1 || cursors.lastIndexOf(null) !== start) return null;
  const out = [start];
  const used = new Set(out);
  while (out.length < pages.length) {
    const next = pages[out.at(-1) ?? -1]?.['nextCursor'];
    if (typeof next !== 'string') return null;
    // A held-back page hands back the cursor it was sent, so the next page
    // may carry the same cursor as the one before: take the first unused.
    const j = cursors.findIndex((c, k) => c === next && !used.has(k));
    if (j === -1) return null;
    out.push(j);
    used.add(j);
  }
  return out;
}

/**
 * Each reason the pages, in walk order, do not link by their cursors: the
 * first page requested with a cursor (a page before it is missing), or a page
 * requested with a cursor other than the nextCursor of the page before it.
 * Empty when they link, and when no page states its cursor (one note says so);
 * a walk where only some pages state it gets a reason for each that does not.
 */
export function cursorLinkReasons(pages: ReadonlyArray<Record<string, unknown>>, notes: string[]): string[] {
  const cursors = pages.map(requestCursor);
  if (cursors.every((c) => c === undefined)) {
    if (pages.length > 0) notes.push('No page states the cursor it was requested with (exportMetadata.cursor, from Server 4.0.0), so a page missing between two given pages is seen only where a chain shows it.');
    return [];
  }
  const reasons: string[] = [];
  cursors.forEach((cursor, i) => {
    const n = i + 1;
    if (cursor === undefined) {
      reasons.push(`Page ${n} states no cursor it was requested with, and other pages do: they are not one walk from one Server.`);
      return;
    }
    if (i === 0) {
      if (cursor !== null) reasons.push('The first page was requested with a cursor (exportMetadata.cursor), so the page or pages before it are missing. Add them, starting from the page requested with none.');
      return;
    }
    const before = pages[i - 1]?.['nextCursor'];
    if (cursor === null) reasons.push(`Page ${n} was requested with no cursor, so it starts another walk: the pages are not one walk.`);
    else if (cursor !== before) reasons.push(`Page ${n} was requested with a cursor other than page ${i}'s nextCursor: a page between them is missing, or the pages are not one walk.`);
  });
  return reasons;
}

/** Which of the pages state the cursor they were requested with. */
export function cursorsStated(pages: ReadonlyArray<Record<string, unknown>>): 'all' | 'some' | 'none' {
  const stated = pages.filter((p) => requestCursor(p) !== undefined).length;
  return stated === 0 ? 'none' : stated === pages.length ? 'all' : 'some';
}

/** Throw `TypeError` on an `exportDate` that is not a strict RFC 3339 instant. */
export function assertExportDate(fn: string, value: unknown): void {
  if (value === undefined) return;
  if (typeof value !== 'string' || Number.isNaN(rfc3339Ms(value))) {
    throw new TypeError(`${fn}: exportDate must be an RFC 3339 instant such as 2026-12-04T10:00:00Z (got ${JSON.stringify(value)}).`);
  }
}

/** The key material every page carries, merged across the walk, and what disagreed. */
export interface MergedMetadata {
  meta: Omit<RecordAuditExportInput['exportMetadata'], 'recordId'>;
  findings: ExportWalkFinding[];
  unsignedFields: string[];
}

/**
 * Merge the key material of every page. A key, a key statement, a batch head
 * or a history seal that two pages carry under one id with different bytes is
 * EXPORT_PAGE_CONFLICT, and the first page's stands. A key's window may close
 * during a walk (a retirement, or a distrust instant added), so a later page's
 * window wins where it only adds those; any other difference is a conflict.
 * New keys and statements on later pages are added. `anchoredFrom` is the last
 * page's: the Server's own key, which can change during a walk.
 */
export function mergePageMetadata(pages: ReadonlyArray<{ exportMetadata: ExportPageMetadata; verificationGuide?: { unsignedFields?: string[] } }>): MergedMetadata {
  const findings: ExportWalkFinding[] = [];
  const keys: Record<string, string> = {};
  const windows: Record<string, SigningKeyWindow> = {};
  const statements: Record<string, PublishedKeyStatement[]> = {};
  const statementPage = new Map<string, number>();
  const heads = new Map<string, { head: NonNullable<ExportPageMetadata['batchHeads']>[number]; page: number }>();
  const seals = new Map<string, { seal: Record<string, unknown>; page: number }>();
  const unsigned = new Set<string>();
  let anchoredFrom: string | null | undefined;
  let format: { exportFormatVersion?: string; canonicalization?: string } | null = null;
  pages.forEach((p, i) => {
    const n = i + 1;
    const m: ExportPageMetadata = p.exportMetadata;
    // The walk is read in the first page's format, or in the first other
    // format a later page states, so a page this verifier does not read
    // fails UNSUPPORTED_FORMAT by name.
    const supported = (f: { exportFormatVersion?: string; canonicalization?: string }): boolean =>
      f.exportFormatVersion === '2.0' && f.canonicalization === 'RFC8949-CDE';
    if (format === null || (supported(format) && !supported(m))) {
      format = { exportFormatVersion: m.exportFormatVersion, canonicalization: m.canonicalization };
    }
    for (const [keyId, spki] of Object.entries(isRecord(m.signingPublicKeys) ? m.signingPublicKeys : {})) {
      if (keys[keyId] === undefined) keys[keyId] = spki;
      else if (keys[keyId] !== spki) findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Page ${n} publishes key ${keyId} as different bytes than an earlier page.` });
    }
    for (const [keyId, window] of Object.entries(isRecord(m.signingKeyWindows) ? m.signingKeyWindows : {})) {
      const known = windows[keyId];
      if (known === undefined || !isRecord(window)) {
        if (known === undefined) windows[keyId] = window;
        continue;
      }
      const closes = known.activatedAt === window.activatedAt
        && (known.retiredAt === window.retiredAt || known.retiredAt === null)
        && (known.distrustedFrom === window.distrustedFrom || known.distrustedFrom === undefined);
      if (closes) windows[keyId] = window;
      else findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Page ${n} gives key ${keyId} the window ${JSON.stringify(window)}, and an earlier page ${JSON.stringify(known)}: a window only closes during a walk.` });
    }
    for (const [keyId, list] of Object.entries(isRecord(m.signingKeyStatements) ? m.signingKeyStatements : {})) {
      if (!Array.isArray(list)) {
        statements[keyId] ??= list as PublishedKeyStatement[];
        continue;
      }
      const into = (statements[keyId] ??= []);
      for (const st of list) {
        const id = isRecord(st) && typeof st['id'] === 'string' ? `${keyId}|${st['id']}` : null;
        const same = into.find((s) => (id !== null && isRecord(s) && `${keyId}|${String(s['id'])}` === id) || deepEqual(s, st));
        if (same === undefined) {
          into.push(st);
          if (id !== null) statementPage.set(id, n);
        } else if (!deepEqual(same, st)) {
          findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Page ${n} carries key statement ${String((st as unknown as Record<string, unknown>)['id'])} of key ${keyId} with different content than page ${statementPage.get(id ?? '') ?? 'an earlier one'}.` });
        }
      }
    }
    for (const head of Array.isArray(m.batchHeads) ? m.batchHeads : []) {
      if (!isRecord(head) || typeof head['id'] !== 'string') continue;
      const id = head['id'].toLowerCase();
      const known = heads.get(id);
      if (known === undefined) heads.set(id, { head, page: n });
      else if (!deepEqual(known.head, head)) findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Page ${n} carries batch head ${head['id']} with different content than page ${known.page}.` });
    }
    for (const seal of Array.isArray(m.historySeals) ? m.historySeals : []) {
      if (!isRecord(seal) || typeof seal['id'] !== 'string') continue;
      const id = seal['id'].toLowerCase();
      const known = seals.get(id);
      if (known === undefined) seals.set(id, { seal, page: n });
      else if (!deepEqual(known.seal, seal)) findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Page ${n} carries history seal ${seal['id']} with different content than page ${known.page}.` });
    }
    if (m.anchoredFrom !== undefined) anchoredFrom = m.anchoredFrom;
    for (const f of Array.isArray(p.verificationGuide?.unsignedFields) ? p.verificationGuide.unsignedFields : []) {
      if (typeof f === 'string') unsigned.add(f);
    }
  });
  const stated: { exportFormatVersion?: string; canonicalization?: string } = (format as { exportFormatVersion?: string; canonicalization?: string } | null) ?? {};
  const meta: MergedMetadata['meta'] = {
    ...(stated.exportFormatVersion !== undefined ? { exportFormatVersion: stated.exportFormatVersion } : {}),
    ...(stated.canonicalization !== undefined ? { canonicalization: stated.canonicalization } : {}),
    signingPublicKeys: keys,
    signingKeyWindows: windows,
    signingKeyStatements: statements,
    ...(anchoredFrom !== undefined ? { anchoredFrom } : {}),
    ...(heads.size > 0 ? { batchHeads: [...heads.values()].map((h) => h.head) } : {}),
    ...(seals.size > 0 ? { historySeals: [...seals.values()].map((s) => s.seal) as NonNullable<RecordAuditExportInput['exportMetadata']['historySeals']> } : {}),
  };
  return { meta, findings, unsignedFields: [...unsigned] };
}

/** A page row as the record export's entry shape `verifyAuditExport` reads. */
export function entryOfRow(row: ExportPageRow): AuditExportEntryInput {
  const entry: AuditExportEntryInput = {
    integrity: {
      payloadHash: row.payloadHash as string,
      previousHash: row.previousHash as string | null,
      coseSign1: row.coseSign1 as string,
      signingKeyId: row.signingKeyId as string | null,
      ...(row.batch !== undefined ? { batch: row.batch } : {}),
    },
  };
  const copy = <K extends keyof ExportPageRow & keyof AuditExportEntryInput>(key: K): void => {
    if (row[key] !== undefined) (entry as unknown as Record<string, unknown>)[key] = row[key];
  };
  copy('chainPosition');
  copy('createdAt');
  copy('recordId');
  copy('entryType');
  copy('payload');
  copy('actorId');
  copy('actorRole');
  copy('actorOwnerId');
  copy('actorOidcIss');
  copy('actorOidcSub');
  copy('actorOidcSynthesized');
  return entry;
}

/** The lowest and highest safe-integer position among `rows`, or null when none carries one. */
export function positionRange(rows: ReadonlyArray<ExportPageRow>): { first: number; last: number } | null {
  const positions = rows.map((r) => r.chainPosition).filter((p): p is number => Number.isSafeInteger(p) && (p as number) >= 1);
  if (positions.length === 0) return null;
  return { first: Math.min(...positions), last: Math.max(...positions) };
}

/** The base64url JSON object an opaque cursor decodes to, or null. */
export function decodeCursor(cursor: unknown): Record<string, unknown> | null {
  if (typeof cursor !== 'string' || cursor === '') return null;
  try {
    const value: unknown = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    return isRecord(value) ? value : null;
  } catch {
    return null;
  }
}

/** Verdicts from worst to best. */
const VERDICT_ORDER: readonly Verdict[] = ['failed', 'unverifiable', 'unanchored', 'trusted'];

/** The worse of two verdicts. */
export function worseVerdict(a: Verdict, b: Verdict): Verdict {
  return VERDICT_ORDER.indexOf(a) <= VERDICT_ORDER.indexOf(b) ? a : b;
}

const UNSUPPORTED = 'CHAIN_UNSUPPORTED_ALGORITHM';

/** BATCH_UNATTESTED's detail when nothing dated the read of an entry's page (verify-core's own wording, in chain.ts). */
const UNDATED = 'nothing dates when this artifact was cut';

/**
 * Put the walk's result together from its chains and the findings on its
 * pages. The verdict is the worst chain's, `failed` on any page finding, and
 * null on a walk that holds no entry.
 */
export function walkResult(input: {
  chains: ExportChainResult[];
  findings: ExportWalkFinding[];
  walk: ExportWalkReport;
  readTime: Omit<ExportReadTime, 'undated' | 'detail'>;
  anchors: WalkAnchorsReport;
  unsignedFields: string[];
  /** The walk's own caps (`walk_not_read_to_end`, `chain_set_undecided`). */
  capped?: VerdictCap[];
}): ExportWalkResultBase {
  const { chains, findings, walk } = input;
  const empty = walk.entries === 0;
  let verdict: Verdict | null = null;
  let representative: ExportChainResult | undefined;
  for (const c of chains) {
    if (verdict === null || worseVerdict(c.result.verdict, verdict) !== verdict) {
      verdict = c.result.verdict;
      representative = c;
    }
  }
  if (findings.length > 0 && verdict !== null) verdict = 'failed';
  const seen = new Set<string>();
  const capped: VerdictCap[] = [];
  for (const c of [...(input.capped ?? []), ...chains.flatMap((ch) => ch.result.capped)]) {
    if (seen.has(c.detail)) continue;
    seen.add(c.detail);
    capped.push(c);
  }
  if (verdict !== null) verdict = capVerdict(verdict, capped);
  if (empty) verdict = null;
  const valid = !empty && findings.length === 0 && chains.every((c) => c.result.valid);
  const firstFailed = chains.find((c) => c.result.verdict === 'failed' && c.result.brokenAt !== undefined)
    ?? chains.find((c) => c.result.brokenAt !== undefined);
  const brokenAt = findings[0] !== undefined
    ? { chainKey: null, position: 0, code: findings[0].code, detail: findings[0].detail }
    : firstFailed?.result.brokenAt !== undefined
      ? { chainKey: firstFailed.chainKey, ...firstFailed.result.brokenAt }
      : undefined;
  // The key statements are the walk's, read once per chain: count their
  // uncomputable checks once, and each chain's entries.
  const entryUnsupported = (r: VerifyExportResult): number => r.entries.filter((e) => e.code === UNSUPPORTED).length;
  const rep = representative?.result;
  const algorithms = new Map<string, Uncomputable['algorithms'][number]>();
  for (const c of chains) for (const a of c.result.uncomputable.algorithms) algorithms.set(`${a.algorithm ?? ''}|${a.cause}`, a);
  const uncomputable: Uncomputable = rep === undefined
    ? { count: 0, algorithms: [], consequences: [] }
    : {
        ...rep.uncomputable,
        count: chains.reduce((sum, c) => sum + entryUnsupported(c.result), 0) + Math.max(0, rep.uncomputable.count - entryUnsupported(rep)),
        algorithms: [...algorithms.values()],
        consequences: verdict === 'unverifiable' ? [...new Set(chains.flatMap((c) => c.result.uncomputable.consequences))] : [],
      };
  const undated = chains.flatMap((c) => c.result.entries
    .filter((e) => e.code === 'BATCH_UNATTESTED' && (e.detail ?? '').includes(UNDATED))
    .map((e) => ({ chainKey: c.chainKey, position: e.position })));
  const belowFloor = runtimeBelowFloor();
  return {
    verdict,
    empty,
    valid,
    totalEntries: chains.reduce((sum, c) => sum + c.result.totalEntries, 0),
    verifiedEntries: chains.reduce((sum, c) => sum + c.result.verifiedEntries, 0),
    walk,
    chains,
    findings,
    ...(brokenAt !== undefined ? { brokenAt } : {}),
    // Every chain walks the same merged key material; a chain whose entries
    // carry no verified signature (one still waiting for its batch head)
    // reports that about itself, not about the walk's keys.
    keyTrust: (rep?.keyTrust.status === 'no_anchored_signature' ? chains.find((c) => c.result.keyTrust.status === 'walked')?.result.keyTrust : undefined) ?? rep?.keyTrust ?? null,
    uncomputable,
    readTime: {
      ...input.readTime,
      undated,
      detail: undated.length === 0
        ? null
        : `${undated.length} batched ${undated.length === 1 ? 'entry carries' : 'entries carry'} no inclusion proof on a page that states no read time (exportMetadata.exportDate, which a Server from 4.0.0 writes on every page), and none was given, so each fails BATCH_UNATTESTED, as on an export that states no read time. Give the time the last page was read as exportDate: an entry written within ${BATCH_PENDING_GRACE_SECONDS} seconds before it is read as waiting for its batch head, and one written earlier still fails.`,
    },
    anchors: input.anchors,
    unsignedProjectionFields: input.unsignedFields,
    capped,
    ...(belowFloor !== null ? { runtime: belowFloor } : {}),
  };
}

/** Cap a slice's verdict: a run not held to its chain's start or tip is never `trusted`. */
export function capSlice(result: VerifyExportResult): VerifyExportResult {
  return result.verdict === 'trusted' ? { ...result, verdict: 'unanchored' } : result;
}

/** The options `verifyAuditExport` reads, without the walk's own (the anchor documents go to each chain by its key). */
export function chainOptions<O extends VerifyExportOptions & { exportDate?: string; checkpoints?: unknown }>(options: O): VerifyExportOptions {
  const { exportDate: _date, checkpoints: _checkpoints, anchorDocuments: _documents, acknowledgements: _acknowledgements, ...rest } = options;
  return rest;
}

/**
 * Hold each page's own read time (`exportMetadata.exportDate`) to the signed
 * iat of the entries served on it: a page read before one of its entries was
 * signed states a time that was moved earlier, EXPORT_READ_TIME_INVALID.
 */
export function pageReadTimeFindings(pages: ReadonlyArray<{ data: ExportPageRow[]; exportMetadata: ExportPageMetadata }>): ExportWalkFinding[] {
  const out: ExportWalkFinding[] = [];
  pages.forEach((page, i) => {
    const own: unknown = page.exportMetadata.exportDate;
    const ms = typeof own === 'string' ? rfc3339Ms(own) : NaN;
    if (Number.isNaN(ms)) return;
    for (const row of page.data) {
      const iat = rowIat(row);
      if (iat !== null && iat * 1000 > ms) {
        out.push({ code: 'EXPORT_READ_TIME_INVALID', page: i + 1, detail: `Page ${i + 1} states exportMetadata.exportDate ${String(own)}, and its entry ${String(row.id)} (position ${String(row.chainPosition)}) is signed at iat ${iat} (${new Date(iat * 1000).toISOString()}), later: the page's read time was moved earlier than the read, which can set aside an anchor that shows a cut.` });
        return;
      }
    }
  });
  return out;
}

/** The signed iat of a row's envelope, or null. */
export function rowIat(row: ExportPageRow): number | null {
  if (typeof row.coseSign1 !== 'string') return null;
  const iat = decodeSignedClaim(Buffer.from(row.coseSign1, 'base64'))?.iat;
  return typeof iat === 'number' && Number.isFinite(iat) && Math.abs(iat) < 8.64e12 ? iat : null;
}

/**
 * Throw `TypeError` when the caller's `exportDate` is earlier than the signed
 * iat of an entry the pages hold: the walk was read after that entry.
 */
export function assertWalkReadAfterSigned(fn: string, exportDate: string | undefined, pages: ReadonlyArray<{ data: ExportPageRow[] }>): void {
  if (exportDate === undefined) return;
  const ms = rfc3339Ms(exportDate);
  for (const page of pages) {
    for (const row of page.data) {
      const iat = rowIat(row);
      if (iat !== null && iat * 1000 > ms) {
        throw new TypeError(`${fn}: exportDate ${exportDate} is earlier than entry ${String(row.id)} (position ${String(row.chainPosition)} of ${row.recordId == null ? 'the schema chain' : `record ${row.recordId}`}), signed at iat ${iat} (${new Date(iat * 1000).toISOString()}): the walk was read after that. Give the time the last page was read.`);
      }
    }
  }
}

/** How far a chain is held when no listed checkpoint was given for it. */
export function heldByPages(lastPosition: number): ChainHeldTo {
  return { position: lastPosition, by: 'page_content', checkpoint: null, checkpoints: [], detail: `Held to position ${lastPosition} by the page content.` };
}
