/**
 * Verify a walk of the bulk export, `GET /v1/audit-vault/export`: every page
 * of one query, from the first to the one whose `nextCursor` is null.
 *
 * A page carries a slice of the vault in insertion order, the record chains
 * interleaved, so one page usually ends inside several chains. The walk is
 * the unit: its rows are grouped by `recordId`, each group is put in chain
 * order and verified as a record export of those entries is (keys and their
 * trust walk, signatures, links, signed claims, batch proofs, the payload
 * binding with `on_behalf_of` and `traceparent` restored from the envelope,
 * and the signed record id), with the key material of every page merged.
 *
 * A chain the walk holds from position 1, in a walk read to its end, gets
 * the record export's verdict. One that starts above position 1 (a `from`
 * filter, or a walk begun past its first page), or whose tip the walk does
 * not establish (a walk that stops before its end), is a slice: its entries
 * and the links between them are verified, the first entry's link to the
 * entry before it is taken from the row, and the verdict reads at best
 * `unanchored`. A query with a `to` bound ends every chain at that instant,
 * so its chains are slices too. The bound is read from the walk's cursors,
 * or from the page's `queryHash` (the hash of the query's filter) on a walk
 * of one page, which carries no cursor; a walk whose pages establish neither
 * holds every chain as a slice. A missing position inside the run is
 * CHAIN_POSITION_GAP, as on a record export.
 *
 * Every chain is verified through the last position the walk holds of it,
 * held there by the page content, or by a listed signed checkpoint of that
 * position (`checkpoints`). A slice from position 1 whose last position such
 * a checkpoint signs is whole through it.
 *
 * Each page states the instant the Server read it (`exportMetadata.exportDate`,
 * taken after its entries and their batch proofs). A batched row served
 * without a proof is judged against the read time of its own page, and
 * anchors are judged through the latest page's.
 */
import { createHash } from 'node:crypto';
import type { AnchorDocumentInput, AnchorVerdict, RewindAcknowledgement } from './anchors.js';
import { signedRecordId, verifyExportChain, type ChainReading, type RecordAuditExportInput, type VerifyExportOptions, type VerifyExportResult } from './audit-export.js';
import { PLATFORM_OPS_CHAIN_KEY } from './history-seal.js';
import { assertKnownOptions } from './options.js';
import { deepEqual } from './primitives.js';
import {
  assertWalkAnchorDocuments,
  chainNotHeldVerdict,
  groupAnchorDocuments,
  judgedThroughOf,
  judgedThroughSourceOf,
  platformOpsAcknowledgements,
  readCheckpointPages,
  walkAnchorsReport,
  type WalkAcknowledgements,
} from './walk-anchors.js';
import { listedEnvelopeShas, type ChainHeldTo, type VaultCheckpointsPage } from './walk-checkpoints.js';
import {
  assertExportDate,
  capSlice,
  chainOptions,
  decodeCursor,
  entryOfRow,
  heldByPages,
  isRecord,
  latestReadTime,
  mergePageMetadata,
  pageReadTimes,
  positionRange,
  readPages,
  walkResult,
  type BulkExportPage,
  type PageReadTime,
  type ExportChainResult,
  type ExportPageRow,
  type ExportWalkFinding,
  type ExportWalkInput,
  type ExportWalkResultBase,
} from './export-pages.js';

export interface VerifyBulkExportOptions extends Pick<VerifyExportOptions, 'publicKeys' | 'requireKeyId' | 'requireSuppliedKeys' | 'trustAnchors' | 'distrustedKeys' | 'agentKeys' | 'federationKeys' | 'allowAfterRetirement'> {
  /**
   * Anchor documents from the Server's anchor bucket. Each is compared with
   * the chain its checkpoint signs, when the walk holds that chain, as on a
   * record export (`VerifyExportOptions.anchorDocuments`), judged through the
   * walk's read time, the latest page read time (`readTime.exportDate`): an
   * anchor signed after it, less one second, is listed and not judged. With
   * no page read time, an anchor at or below the last entry the walk holds of
   * its chain is judged and one above it is listed. On a
   * chain the walk holds in part, an anchor outside the run it holds reads
   * `chain_held_in_part`. Acknowledgements of lost history are the
   * RESTORE_EPOCH entries of the platform-ops chain, when the walk holds that
   * chain whole (a walk under a platform key); otherwise none is in reach.
   */
  anchorDocuments?: ReadonlyArray<AnchorDocumentInput>;
  /**
   * Pages of `GET /v1/audit-vault/checkpoints`. Each listed checkpoint filed
   * under a chain the walk holds is verified (claim, key, signature, key
   * window) and held to the entry at its position; one at the last position
   * the walk holds holds the chain's end there (`chains[].heldTo`). A
   * disagreement fails the chain: CHECKPOINT_HASH_MISMATCH, or
   * CHECKPOINT_ROW_MISSING for one signed before `exportDate` above the
   * last entry of a chain whose tip the walk establishes.
   */
  checkpoints?: ReadonlyArray<VaultCheckpointsPage>;
  /**
   * When the last page of the walk was read (RFC 3339), for pages that state
   * no read time of their own: a page from a Server before 4.0.0 carries no
   * `exportMetadata.exportDate`. A page that states one is read at its own,
   * whatever this says; `readTime` reports which source dated each chain.
   *
   * A batched entry that carries no inclusion proof is read as waiting for
   * its batch head when it was written within `BATCH_PENDING_GRACE_SECONDS`
   * before its page's read time, and fails BATCH_UNATTESTED when written
   * earlier. An entry on a page nothing dates fails BATCH_UNATTESTED, as on
   * a record export that states no read time, and `readTime.undated` lists
   * it. Every page was read at or before the last, so the last page's time
   * excuses no entry its own page's time would not.
   */
  exportDate?: string;
}

/** The result of `verifyBulkExport`. */
export interface VerifyBulkExportResult extends ExportWalkResultBase {
  kind: 'bulk';
  /**
   * What the Server stated about each page, in page order: its check of the
   * links between rows of one record that sit next to each other on the page
   * (`chainMetadata.hashChainValid`, null where a page states none). Unsigned,
   * and no part of the verdict.
   */
  serverStatement: { hashChainValid: Array<boolean | null> };
  /**
   * The query the pages were served under, as far as the pages establish
   * it. A `to` bound ends every chain at an instant rather than at its tip,
   * so a chain's tip is established only on a walk whose query is.
   */
  query: BulkWalkQuery;
}

/** The query a bulk walk was served under. */
export interface BulkWalkQuery {
  /** The pages establish the query's time bounds. */
  established: boolean;
  /**
   * `query_hash`: a page's `bulkExport.queryHash` (or `bulkExports[].queryHash`)
   * is the hash of this filter. `cursor`: the walk's cursors carry its scope.
   * Null when neither establishes it.
   */
  source: 'query_hash' | 'cursor' | null;
  filter: { from: string | null; to: string | null; recordId: string | null; agentId: string | null; limit: number | null } | null;
  detail: string;
}

const OPTIONS = ['publicKeys', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'distrustedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'anchorDocuments', 'checkpoints', 'exportDate'] as const satisfies ReadonlyArray<keyof VerifyBulkExportOptions>;

/** The keyset position before every entry: the cursor an empty first page returns. */
const UUIDV7_ORIGIN = '00000000-0000-7000-8000-000000000000';

const SCHEMA_ENTRY_TYPES: ReadonlySet<string> = new Set(['SCHEMA_REGISTERED', 'SCHEMA_IMPORTED', 'SCHEMA_DIGEST_MISMATCH']);

/**
 * Verify a walk of the bulk export offline.
 *
 * `pages` is the walk in page order: parsed JSON pages, or the NDJSON text
 * of each page (`?format=ndjson`), or one string holding the NDJSON of every
 * page one after another. A single page is read as a walk of one.
 *
 * Throws `TypeError` when the input holds no page or is not bulk export
 * pages (a page of the schema-chain export names `verifySchemaChainExport`),
 * on a malformed option, and on `expectedEntryCount`, which holds one chain and a walk holds
 * many. A malformed entry inside a well-formed page is a failure on its
 * chain, never a throw.
 */
export function verifyBulkExport(pages: ExportWalkInput<BulkExportPage>, options: VerifyBulkExportOptions = {}): VerifyBulkExportResult {
  if (isRecord(options) && 'expectedEntryCount' in options) {
    throw new TypeError('verifyBulkExport: expectedEntryCount holds one chain\'s length, and a bulk walk holds many. Hold a record\'s chain to a count with its GET /v1/records/{id}/audit-export document and verifyAuditExport.');
  }
  assertKnownOptions('verifyBulkExport', options, OPTIONS);
  assertExportDate('verifyBulkExport', options.exportDate);
  assertWalkAnchorDocuments('verifyBulkExport', options.anchorDocuments);
  const listed = readCheckpointPages('verifyBulkExport', options.checkpoints);
  const read = readPages<BulkExportPage>(pages, 'bulk', 'verifyBulkExport');
  if (read.length === 0) throw new TypeError('verifyBulkExport: the input holds no page.');
  const merged = mergePageMetadata(read.map((r) => r.page));
  const findings: ExportWalkFinding[] = [...merged.findings];
  const incomplete: string[] = [];
  const notes: string[] = [];

  // The rows, each once, by chain in the order the walk first reaches it.
  const byId = new Map<string, { row: ExportPageRow; page: number }>();
  // The page each row kept was served on (0-based), for its read time.
  const rowPage = new Map<ExportPageRow, number>();
  const groups = new Map<string, Map<number | string, ExportPageRow>>();
  let lastId: string | null = null;
  let cursorScope: { page: number; scope: string } | null = null;
  // An upper time bound on the query (its `to`, which every cursor of the
  // walk carries) ends each chain at an instant rather than at its tip.
  let upTo: string | null = null;
  read.forEach(({ page }, i) => {
    const n = i + 1;
    let outOfOrder = false;
    page.data.forEach((row, j) => {
      const id = typeof row.id === 'string' ? row.id.toLowerCase() : null;
      if (id !== null) {
        const seen = byId.get(id);
        if (seen !== undefined) {
          if (deepEqual(seen.row, row)) incomplete.push(`Entry ${row.id} is on page ${seen.page} and on page ${n}: the pages overlap, so they are not one walk.`);
          else findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Entry ${row.id} on page ${n} differs from the entry with that id on page ${seen.page}.` });
          return;
        }
        byId.set(id, { row, page: n });
        if (lastId !== null && id <= lastId) outOfOrder = true;
        lastId = id;
      }
      if (typeof row.recordId !== 'string' || row.recordId === '') {
        findings.push({ code: 'CHAIN_MALFORMED_ENTRY', page: n, detail: `Page ${n} data[${j}]${id === null ? '' : ` (entry ${row.id})`} carries no recordId, so it is on no record chain.` });
        return;
      }
      const key = row.recordId.toLowerCase();
      const group = groups.get(key) ?? new Map<number | string, ExportPageRow>();
      groups.set(key, group);
      const at: number | string = Number.isSafeInteger(row.chainPosition) ? (row.chainPosition as number) : `row ${n}:${j}`;
      const other = group.get(at);
      if (other !== undefined) {
        findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Record ${row.recordId} holds two different entries at position ${String(at)}: ${String(other.id)} and ${String(row.id)}.` });
        return;
      }
      group.set(at, row);
      rowPage.set(row, i);
    });
    if (outOfOrder) incomplete.push(`The entries through page ${n} are not in the order the Server serves them (ascending entry id): the pages are out of order or not from one walk.`);

    const last = i === read.length - 1;
    const ends = page.nextCursor === null && page.hasMore !== true && page.heldBack !== true;
    if ((page.hasMore === true && page.nextCursor === null) || (page.hasMore === false && page.nextCursor !== null)) {
      incomplete.push(`Page ${n} states hasMore ${String(page.hasMore)} with nextCursor ${page.nextCursor === null ? 'null' : 'set'}; the Server sets nextCursor exactly when more entries follow.`);
    }
    if (!last && ends) {
      incomplete.push(`Page ${n} ends the walk (nextCursor null), and ${read.length - n} more page${read.length - n === 1 ? '' : 's'} follow${read.length - n === 1 ? 's' : ''} it: they are not one walk.`);
    }
    if (last && !ends) {
      incomplete.push(page.heldBack === true
        ? `The last page was held back: entries were written above the Server's visibility ceiling and were not yet readable. Request its nextCursor again${typeof page.retryAfterSeconds === 'number' ? ` after ${page.retryAfterSeconds} seconds` : ''} and add the pages that follow.`
        : 'The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk.');
    }
    if (typeof page.nextCursor === 'string') {
      const cursor = decodeCursor(page.nextCursor);
      if (cursor === null || typeof cursor['after_id'] !== 'string') {
        notes.push(`Page ${n}'s nextCursor does not decode as the Server's keyset cursor, so it was not compared with the page's last entry.`);
      } else {
        const expected = lastId ?? UUIDV7_ORIGIN;
        if (cursor['after_id'].toLowerCase() !== expected) {
          incomplete.push(`Page ${n}'s nextCursor resumes after entry ${cursor['after_id']}, and the last entry read through page ${n} is ${expected}: the pages are not one walk.`);
        }
        const { after_id: _position, ...rest } = cursor;
        if (typeof rest['to'] === 'string') upTo = rest['to'];
        const scope = JSON.stringify(Object.keys(rest).sort().map((k) => [k, rest[k]]));
        if (cursorScope === null) cursorScope = { page: n, scope };
        else if (cursorScope.scope !== scope) {
          incomplete.push(`Page ${n}'s nextCursor was issued for another query than page ${cursorScope.page}'s: the pages are not one walk.`);
        }
      }
    }
  });
  const complete = incomplete.length === 0;
  const entries = [...groups.values()].reduce((sum, g) => sum + g.size, 0);
  const readTimes = pageReadTimes(read.map((r) => r.page), options.exportDate, notes);
  const walkRead = latestReadTime(readTimes);
  if (options.exportDate !== undefined && readTimes.every((t) => t.source === 'pages')) {
    notes.push(`exportDate ${options.exportDate} was given, and every page states its own read time (exportMetadata.exportDate): each page was read at its own.`);
  }
  const rowReadTimes = (rows: readonly ExportPageRow[]): PageReadTime[] => rows.map((r) => readTimes[rowPage.get(r) ?? -1] ?? { exportDate: null, source: null });
  const query = walkQuery(read.map((r) => r.page), groups);
  if (query.filter?.to != null) upTo = query.filter.to;

  // Each chain's run and what the walk establishes about its ends.
  interface Plan { chainKey: string; rows: ExportPageRow[]; first: number; last: number; tipOpen: boolean; sliceReason: string | undefined; doc: RecordAuditExportInput; slice: ChainReading['slice'] }
  const plans: Plan[] = [];
  for (const [chainKey, group] of groups) {
    const rows = [...group.values()];
    const range = positionRange(rows);
    const start = range?.first ?? 1;
    const tip = !complete
      ? 'The walk is not established as complete (see walk.incomplete), so the chain\'s tip is not established.'
      : upTo !== null
        ? `The query reads entries written up to ${upTo} (its to filter), so the chain's tip is not established.`
        : !query.established
          ? 'The pages do not establish the query (see query), and a to bound ends every chain at an instant, so the chain\'s tip is not established.'
          : null;
    const sliceReason = start > 1
      ? `The walk holds positions ${start} to ${range?.last ?? start} of this chain; ${start === 2 ? 'position 1 is' : `positions 1 to ${start - 1} are`} not in it (a from filter, or a walk begun past its first page).${tip === null ? '' : ` ${tip}`}`
      : tip ?? undefined;
    const startRow = rows.find((r) => r.chainPosition === start);
    plans.push({
      chainKey,
      rows,
      first: range?.first ?? 0,
      last: range?.last ?? 0,
      tipOpen: tip !== null,
      sliceReason,
      doc: {
        exportMetadata: {
          ...merged.meta,
          recordId: rows[0]?.recordId ?? chainKey,
        },
        entries: rows.map(entryOfRow),
        verificationGuide: { unsignedFields: merged.unsignedFields },
      },
      slice: start > 1 || tip !== null ? { startPosition: start, previousHash: start > 1 && typeof startRow?.previousHash === 'string' ? startRow.previousHash : null, openEnd: tip !== null } : undefined,
    });
  }

  const documents = groupAnchorDocuments(options.anchorDocuments);
  const judgedThroughIat = judgedThroughOf(walkRead.exportDate);
  const options$ = chainOptions(options);
  const verifyPlan = (plan: Plan, acknowledgements: readonly RewindAcknowledgement[]): { result: VerifyExportResult; heldTo: ChainHeldTo } => {
    const docs = documents.byChain.get(plan.chainKey);
    const rowsListed = listed?.get(plan.chainKey) ?? [];
    let heldTo = heldByPages(plan.last);
    const reading: ChainReading = {
      ...(plan.slice !== undefined ? { slice: plan.slice } : {}),
      entryReadTimes: rowReadTimes(plan.rows).map((t) => t.exportDate),
      identity: (list) => recordChainIdentity(plan.doc.exportMetadata.recordId, list),
      anchors: {
        judgedThroughIat,
        ...(plan.sliceReason !== undefined ? { heldInPart: { ...(plan.first > 1 ? { firstHeld: plan.first } : {}), ...(plan.tipOpen ? { lastHeld: plan.last } : {}), reason: plan.sliceReason } } : {}),
        acknowledgements,
        checkpoints: listedEnvelopeShas(rowsListed),
      },
      ...(rowsListed.length > 0
        ? { listedCheckpoints: { rows: rowsListed, view: { firstHeld: plan.first, lastHeld: plan.last, tipEstablished: !plan.tipOpen, judgedThroughIat }, report: (h: ChainHeldTo) => { heldTo = h; } } }
        : {}),
    };
    const result = verifyExportChain(plan.doc, { ...options$, ...(docs !== undefined ? { anchorDocuments: docs } : {}) }, reading);
    return { result, heldTo };
  };

  // The platform-ops chain first: a walk that holds it whole holds the
  // acknowledgements of lost history every other chain's anchors are read with.
  const results = new Map<string, { result: VerifyExportResult; heldTo: ChainHeldTo }>();
  let acknowledgements: RewindAcknowledgement[] = [];
  let ackSource: WalkAcknowledgements;
  const ops = plans.find((p) => p.chainKey === PLATFORM_OPS_CHAIN_KEY);
  if (ops === undefined) {
    ackSource = { source: 'none', items: [], detail: 'The walk holds no platform-ops chain (a walk under an org admin key leaves it out), so no acknowledgement of lost history is in reach and none accounts for a disagreement.' };
  } else {
    const firstRun = verifyPlan(ops, []);
    const whole = ops.first === 1 && (!ops.tipOpen || (firstRun.heldTo.by === 'signed_checkpoint'));
    if (!whole) {
      ackSource = { source: 'none', items: [], detail: `The walk holds the platform-ops chain in part (positions ${ops.first} to ${ops.last}), so its acknowledgements of lost history are not established and none accounts for a disagreement.` };
      results.set(ops.chainKey, firstRun);
    } else {
      acknowledgements = platformOpsAcknowledgements(ops.rows, firstRun.result);
      ackSource = {
        source: 'platform-ops-chain',
        items: acknowledgements.map((a) => ({ entryId: a.entryId, chainPosition: a.chainPosition, state: a.state, iat: a.iat })),
        detail: `The walk holds the platform-ops chain whole (positions 1 to ${ops.last}); its RESTORE_EPOCH entries that verified with their links are the acknowledgements of lost history (${acknowledgements.length}).`,
      };
      results.set(ops.chainKey, documents.byChain.has(ops.chainKey) && acknowledgements.length > 0 ? verifyPlan(ops, acknowledgements) : firstRun);
    }
  }

  const chains: ExportChainResult[] = [];
  const verdicts: Array<AnchorVerdict & { chainKey: string | null }> = documents.unreadable.map((v) => ({ ...v, chainKey: null }));
  for (const plan of plans) {
    const { result, heldTo } = results.get(plan.chainKey) ?? verifyPlan(plan, acknowledgements);
    // A run from position 1 that reaches a signed checkpoint is whole through it.
    const wholeThrough = plan.first === 1 && plan.tipOpen && heldTo.by === 'signed_checkpoint';
    const sliceReason = wholeThrough ? undefined : plan.sliceReason;
    for (const v of result.anchors.verdicts) verdicts.push({ ...v, chainKey: plan.doc.exportMetadata.recordId });
    chains.push({
      chainKey: plan.doc.exportMetadata.recordId,
      chain: plan.chainKey === PLATFORM_OPS_CHAIN_KEY ? 'platform-ops' : 'record',
      firstPosition: plan.first,
      lastPosition: plan.last,
      extent: sliceReason === undefined ? 'whole' : 'slice',
      ...(sliceReason !== undefined ? { sliceReason } : {}),
      heldTo,
      result: sliceReason === undefined ? result : capSlice(result),
    });
  }
  for (const [chainKey, docs] of documents.byChain) {
    if (groups.has(chainKey)) continue;
    for (const d of docs) verdicts.push(chainNotHeldVerdict(chainKey, d, ops === undefined ? 'The walk holds no platform-ops chain, so it is a walk of one org\'s chains or of part of the vault.' : 'The walk read no entry of it.'));
  }
  if (listed !== null) {
    const other = [...listed.entries()].filter(([key]) => !groups.has(key)).reduce((sum, [, list]) => sum + list.length, 0);
    if (other > 0) notes.push(`${other} listed checkpoint${other === 1 ? ' is' : 's are'} filed under chains the walk holds no entry of, and ${other === 1 ? 'was' : 'were'} not compared.`);
  }
  // Options are refused the same way whether or not the walk holds an entry.
  if (chains.length === 0) verifyExportChain({ exportMetadata: { recordId: UUIDV7_ORIGIN, exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE' }, entries: [] }, options$, {});

  return {
    kind: 'bulk',
    ...walkResult({
      chains,
      findings,
      walk: { pages: read.length, entries, complete, incomplete, notes },
      readTime: {
        exportDate: walkRead.exportDate,
        source: walkRead.source,
        chains: plans.map((plan) => {
          const { exportDate, source } = latestReadTime(rowReadTimes(plan.rows));
          return { chainKey: plan.doc.exportMetadata.recordId, exportDate, source };
        }),
      },
      anchors: walkAnchorsReport({
        given: (options.anchorDocuments?.length ?? 0) > 0,
        judgedThroughIat,
        judgedThroughSource: judgedThroughIat === null ? null : judgedThroughSourceOf(walkRead.latestSource),
        acknowledgements: ackSource,
        verdicts,
      }),
      unsignedFields: merged.unsignedFields,
    }),
    serverStatement: { hashChainValid: read.map(({ page }) => (typeof page.chainMetadata.hashChainValid === 'boolean' ? page.chainMetadata.hashChainValid : null)) },
    query,
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The bulk export's largest page. */
const MAX_LIMIT = 500;

/** The RFC 8785 form of the filter a bulk page's read-transparency manifest hashes. */
function filterHash(filter: { agentId: string | null; cursor: string | null; from: string | null; limit: number; recordId: string | null; to: string | null }): string {
  const ordered = { agentId: filter.agentId, cursor: filter.cursor, from: filter.from, limit: filter.limit, recordId: filter.recordId, to: filter.to };
  return createHash('sha256').update(JSON.stringify(ordered), 'utf8').digest('hex');
}

/**
 * The query the pages were served under. A page logged as a read carries the
 * hash of its filter (`queryHash`); the filter is found by hashing the ones
 * the pages make possible: the scope the walk's cursors carry, or, on a walk
 * whose cursors carry none, no time bound with no record or agent filter, the
 * one record every row is on, or an agent some row names, each at every page
 * size. A query a filter outside these was served under (a time bound on a
 * walk of one page) is not established.
 */
function walkQuery(pages: readonly BulkExportPage[], groups: ReadonlyMap<string, unknown>): BulkWalkQuery {
  let scope: Record<string, unknown> | null = null;
  for (const page of pages) {
    const cursor = decodeCursor(page.nextCursor);
    if (cursor !== null && typeof cursor['after_id'] === 'string') {
      scope = cursor;
      break;
    }
  }
  const text = (v: unknown): string | null => (typeof v === 'string' ? v : null);
  const scopes: Array<{ from: string | null; to: string | null; recordId: string | null; agentId: string | null }> = [];
  if (scope !== null) {
    scopes.push({ from: text(scope['from']), to: text(scope['to']), recordId: text(scope['recordId']), agentId: text(scope['agentId']) });
  } else {
    const records = groups.size === 1 ? [null, ...pages.flatMap((p) => p.data.map((r) => text(r.recordId))).slice(0, 1)] : [null];
    const agents = new Set<string>();
    for (const p of pages) for (const r of p.data) if (typeof r.actorOwnerId === 'string' && UUID.test(r.actorOwnerId)) agents.add(r.actorOwnerId);
    for (const recordId of records) for (const agentId of [null, ...agents]) scopes.push({ from: null, to: null, recordId, agentId });
  }
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i];
    const hashes = new Set([page.bulkExport?.queryHash, ...(Array.isArray(page.bulkExports) ? page.bulkExports.map((b) => b.queryHash) : [])].filter((h): h is string => typeof h === 'string'));
    if (hashes.size === 0) continue;
    const cursor = i === 0 ? null : text(pages[i - 1]?.nextCursor);
    for (const s of scopes) {
      for (let limit = 1; limit <= MAX_LIMIT; limit++) {
        if (!hashes.has(filterHash({ ...s, cursor, limit }))) continue;
        return {
          established: true,
          source: 'query_hash',
          filter: { ...s, limit },
          detail: `Page ${i + 1}'s queryHash is the hash of this filter${s.to === null ? ': the query has no to bound' : `: the query reads entries written before ${s.to}`}.`,
        };
      }
    }
  }
  if (scope !== null) {
    const s = scopes[0];
    return { established: true, source: 'cursor', filter: { ...s, limit: null }, detail: 'The walk\'s cursors carry the query\'s scope.' };
  }
  return {
    established: false,
    source: null,
    filter: null,
    detail: 'No page carries a cursor with the query\'s scope, and no page\'s queryHash is the hash of a filter with no time bound (a page read by a key whose reads are not logged carries none). The query may carry a to bound, so the chains\' tips are not established: each chain is verified through the last position the walk holds.',
  };
}

/**
 * A record chain's entries held to the record they are filed under, as on a
 * record export, and to being record entries: a schema-registry entry type
 * belongs on a schema chain.
 */
function recordChainIdentity(recordId: string, entries: ReadonlyArray<unknown>): ReturnType<typeof signedRecordId> {
  const own = signedRecordId(recordId, entries);
  if (own.finding !== undefined) return own;
  const schema = entries.find((e) => isRecord(e) && typeof e['entryType'] === 'string' && SCHEMA_ENTRY_TYPES.has(e['entryType']));
  if (schema === undefined || !isRecord(schema)) return own;
  return {
    recordId: own.recordId,
    finding: {
      position: typeof schema['chainPosition'] === 'number' ? schema['chainPosition'] : 0,
      code: 'CHAIN_PAYLOAD_BINDING_MISMATCH',
      detail: `The entry is a ${String(schema['entryType'])} entry, which the Server writes on a schema chain, on record ${recordId}'s chain.`,
    },
  };
}
