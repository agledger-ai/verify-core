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
import { anchorDocumentIat, compareCheckpointAnchors, pageAcknowledgementCopyDisagreement, verifyRewindAcknowledgements, type AnchorDocumentInput, type AnchorVerdict, type RewindAcknowledgement } from './anchors.js';
import { readAcknowledgementSources, type AcknowledgementSource } from './acknowledgements.js';
import { signedRecordId, verifyExportChain, type ChainReading, type RecordAuditExportInput, type VerdictCap, type VerifyExportOptions, type VerifyExportResult } from './audit-export.js';
import type { KeyRegistry } from './chain.js';
import { decodeSignedClaim } from './claim.js';
import { rfc3339Ms } from './instant.js';
import { schemaCheckpointKey } from './schema-chain-export.js';
import { PLATFORM_OPS_CHAIN_KEY } from './history-seal.js';
import { assertKnownOptions } from './options.js';
import { deepEqual } from './primitives.js';
import {
  assertWalkAnchorDocuments,
  groupAnchorDocuments,
  judgedThroughOf,
  judgedThroughSourceOf,
  platformOpsAcknowledgements,
  readCheckpointPages,
  walkAnchorsReport,
  type WalkAcknowledgements,
} from './walk-anchors.js';
import { judgeListedCheckpoints, listedEnvelopeShas, type ChainHeldTo, type VaultCheckpointRow, type VaultCheckpointsPage } from './walk-checkpoints.js';
import {
  assertExportDate,
  capSlice,
  chainOptions,
  cursorLinkReasons, cursorsStated, decodeCursor,
  entryOfRow,
  heldByPages,
  isRecord,
  latestReadTime,
  mergePageMetadata,
  assertWalkReadAfterSigned,
  pageReadTimeFindings,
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
   * chain whole (a walk under a platform key), and those `acknowledgements`
   * gives.
   *
   * A document of a chain the walk holds no entry of is held to the walk's
   * query as a listed checkpoint is (`checkpoints`, `chainSet`): inside it,
   * one that verifies under a trusted key and was signed before the read
   * fails ANCHOR_CHAIN_CUT unless an acknowledgement accounts for it.
   */
  anchorDocuments?: ReadonlyArray<AnchorDocumentInput>;
  /**
   * Acknowledgements of lost history the walk does not carry, as
   * `VerifyExportOptions.acknowledgements` takes them: record exports, pages
   * of a walk under a platform key, or `acknowledgedRewinds` items. An org
   * admin's walk leaves out the platform-ops chain that holds them.
   */
  acknowledgements?: ReadonlyArray<AcknowledgementSource>;
  /**
   * Pages of `GET /v1/audit-vault/checkpoints`. Each listed checkpoint filed
   * under a chain the walk holds is verified (claim, key, signature, key
   * window) and held to the entry at its position; one at the last position
   * the walk holds holds the chain's end there (`chains[].heldTo`). A
   * disagreement fails the chain: CHECKPOINT_HASH_MISMATCH, or
   * CHECKPOINT_ROW_MISSING for one signed before the read time above the
   * last entry of a chain whose tip the walk establishes.
   *
   * A listed checkpoint of a chain the walk holds no entry of is held to the
   * walk's query (`chainSet`): one inside it that verifies under a trusted
   * key and was signed before the read fails CHECKPOINT_ROW_MISSING (the
   * walk left out a chain it serves); one outside it (another org's chain on
   * an org admin's walk, a schema chain, another record under a recordId
   * filter, a checkpoint signed after the caller's read time) is not
   * compared; one the pages cannot place either way holds the verdict at
   * best `unanchored`.
   */
  checkpoints?: ReadonlyArray<VaultCheckpointsPage>;
  /**
   * When the last page of the walk was read (RFC 3339). Anchors and listed
   * checkpoints are judged through it, less one second, in place of the
   * pages' own `exportMetadata.exportDate`, which nothing signs: one above
   * the last entry held of its chain that is set aside as signed after the
   * read on the pages' own read time, or on none, holds the verdict at best
   * `unanchored` (`capped`). A time earlier than the signed iat of an entry
   * the pages hold throws `TypeError` naming the entry.
   *
   * For batched entries, a page that states its own read time is read at
   * it, whatever this says; this dates the pages that state none (a page
   * from a Server before 4.0.0). `readTime` reports which source dated each
   * chain.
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
  /**
   * Whether the set of chains the walk holds was held to anything signed.
   * The pages' cursors are unsigned, so the chains of the walk are the
   * ones these pages hold, unless a listed checkpoint (`checkpoints`) or an
   * anchor document of another chain shows one missing.
   * - `pages_only`: nothing was given to hold the set to.
   * - `held_to_listing`: every listed checkpoint and anchor document of a
   *   chain the walk holds no entry of was placed inside or outside the
   *   walk's query; one inside it that was signed before the read is a
   *   failure (`missing`).
   * - `undecided`: some could not be placed (`undecided`), and the verdict
   *   reads at best `unanchored`.
   */
  chainSet: BulkWalkChainSet;
  /** The acknowledgements `acknowledgements` gave, each verified from its own envelope. */
  suppliedAcknowledgements: VerifyExportResult['suppliedAcknowledgements'];
}

/** What held the set of chains a bulk walk holds. */
export interface BulkWalkChainSet {
  state: 'pages_only' | 'held_to_listing' | 'undecided';
  detail: string;
  /** Chains a signed checkpoint inside the walk's query names that the walk holds no entry of. */
  missing: string[];
  /** Chains the walk holds no entry of whose checkpoints could not be placed inside or outside its query, each with why. */
  undecided: Array<{ chainKey: string; reason: string }>;
  /** Chains the walk holds no entry of whose checkpoints are outside its query, by why. */
  outside: Array<{ chainKey: string; reason: string }>;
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

const OPTIONS = ['publicKeys', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'distrustedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'anchorDocuments', 'checkpoints', 'exportDate', 'acknowledgements'] as const satisfies ReadonlyArray<keyof VerifyBulkExportOptions>;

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
  const givenSources = readAcknowledgementSources('verifyBulkExport', options.acknowledgements);
  const read = readPages<BulkExportPage>(pages, 'bulk', 'verifyBulkExport');
  // The acknowledgements the pages carry (Server 4.0.0, to every caller),
  // then those the caller gave, each once by entryId. A page's item whose
  // unsigned coveredRanges are not its signed coveredFindings for the chains
  // that page holds fails, as on a record export, and covers nothing.
  const copyFindings: ExportWalkFinding[] = [];
  const badCopies = new Set<string>();
  read.forEach(({ page }, i) => {
    const items = page.exportMetadata.acknowledgedRewinds;
    if (!Array.isArray(items)) return;
    const onPage = new Set(page.data.map((r) => (typeof r.recordId === 'string' ? r.recordId.toLowerCase() : '')).filter((k) => k !== ''));
    items.forEach((item: unknown, j) => {
      const why = pageAcknowledgementCopyDisagreement(item, onPage);
      if (why === null) return;
      const entryId = isRecord(item) && typeof item['entryId'] === 'string' ? item['entryId'] : null;
      if (entryId !== null) badCopies.add(entryId.toLowerCase());
      copyFindings.push({ code: 'REWIND_ACKNOWLEDGEMENT_INVALID', page: i + 1, detail: `Page ${i + 1} exportMetadata.acknowledgedRewinds[${j}] (RESTORE_EPOCH ${entryId ?? 'with no entryId'}): ${why}. It covers nothing.` });
    });
  });
  const pageSources = readAcknowledgementSources('verifyBulkExport', read.flatMap(({ page }) =>
    Array.isArray(page.exportMetadata.acknowledgedRewinds) ? [page.exportMetadata.acknowledgedRewinds] : []))
    .filter((x) => !badCopies.has(String(x.item.entryId).toLowerCase()));
  const pageAckIds = new Set(pageSources.map((x) => String(x.item.entryId).toLowerCase()));
  const suppliedSources = [...pageSources, ...givenSources.filter((x) => !pageAckIds.has(String(x.item.entryId).toLowerCase()))];
  const givenCount = suppliedSources.length - pageSources.length;
  if (read.length === 0) throw new TypeError('verifyBulkExport: the input holds no page.');
  assertWalkReadAfterSigned('verifyBulkExport', options.exportDate, read.map((r) => r.page));
  const merged = mergePageMetadata(read.map((r) => r.page));
  const findings: ExportWalkFinding[] = [...merged.findings, ...pageReadTimeFindings(read.map((r) => r.page)), ...copyFindings];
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
  incomplete.push(...cursorLinkReasons(read.map((r) => r.page as unknown as Record<string, unknown>), notes));
  const cursors = cursorsStated(read.map((r) => r.page as unknown as Record<string, unknown>));
  const query = walkQuery(read.map((r) => r.page), groups);
  // Whether the walk reaches its end as one walk: what establishes each
  // chain's tip.
  const tailComplete = incomplete.length === 0;
  // A chain that starts above position 1 on a walk with no from bound shows
  // a page missing before the one it starts on. That leaves the tips of the
  // other chains where they were, and the walk is still not every page.
  if (query.established && query.filter?.from == null) {
    for (const [chainKey, group] of groups) {
      const first = positionRange([...group.values()])?.first ?? 1;
      if (first > 1) incomplete.push(`Chain ${chainKey} starts at position ${first} on a walk with no from bound: the page${first === 2 ? '' : 's'} holding position${first === 2 ? '' : 's'} 1${first === 2 ? '' : ` to ${first - 1}`} of it ${first === 2 ? 'is' : 'are'} missing.`);
    }
  }
  const complete = incomplete.length === 0;
  const entries = [...groups.values()].reduce((sum, g) => sum + g.size, 0);
  const readTimes = pageReadTimes(read.map((r) => r.page), options.exportDate, notes);
  const walkRead = latestReadTime(readTimes);
  if (options.exportDate !== undefined && readTimes.every((t) => t.source === 'pages')) {
    notes.push(`exportDate ${options.exportDate} was given, and every page states its own read time (exportMetadata.exportDate): each page was read at its own.`);
  }
  const rowReadTimes = (rows: readonly ExportPageRow[]): PageReadTime[] => rows.map((r) => readTimes[rowPage.get(r) ?? -1] ?? { exportDate: null, source: null });
  if (query.filter?.to != null) upTo = query.filter.to;

  // Each chain's run and what the walk establishes about its ends.
  interface Plan { chainKey: string; rows: ExportPageRow[]; first: number; last: number; tipOpen: boolean; sliceReason: string | undefined; doc: RecordAuditExportInput; slice: ChainReading['slice'] }
  const plans: Plan[] = [];
  for (const [chainKey, group] of groups) {
    const rows = [...group.values()];
    const range = positionRange(rows);
    const start = range?.first ?? 1;
    const tip = !tailComplete
      ? 'The walk does not end at a null nextCursor, or shows a page missing (see walk.incomplete), so the chain\'s tip is not established.'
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
  // The caller's read time first: the pages' own is unsigned.
  const readTimeGiven = options.exportDate !== undefined;
  const judgedThroughIat = judgedThroughOf(readTimeGiven ? options.exportDate : walkRead.exportDate);
  const options$ = chainOptions(options);
  let registry: { keys: KeyRegistry; signingSince: string | null } | null = null;
  const captureKeys = (keys: KeyRegistry, signingSince: string | null): void => {
    registry ??= { keys, signingSince };
  };
  const verifyPlan = (plan: Plan, acknowledgements: readonly RewindAcknowledgement[]): { result: VerifyExportResult; heldTo: ChainHeldTo } => {
    const docs = documents.byChain.get(plan.chainKey);
    const rowsListed = listed?.get(plan.chainKey) ?? [];
    let heldTo = heldByPages(plan.last);
    const reading: ChainReading = {
      ...(plan.slice !== undefined ? { slice: plan.slice } : {}),
      entryReadTimes: rowReadTimes(plan.rows).map((t) => t.exportDate),
      identity: (list) => recordChainIdentity(plan.doc.exportMetadata.recordId, list),
      keys: captureKeys,
      anchors: {
        judgedThroughIat,
        readTimeGiven,
        ...(plan.sliceReason !== undefined ? { heldInPart: { ...(plan.first > 1 ? { firstHeld: plan.first } : {}), ...(plan.tipOpen ? { lastHeld: plan.last } : {}), reason: plan.sliceReason } } : {}),
        acknowledgements,
        checkpoints: listedEnvelopeShas(rowsListed),
      },
      ...(rowsListed.length > 0
        ? { listedCheckpoints: { rows: rowsListed, view: { firstHeld: plan.first, lastHeld: plan.last, tipEstablished: !plan.tipOpen, judgedThroughIat, readTimeGiven }, report: (h: ChainHeldTo) => { heldTo = h; } } }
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
  // Acknowledgements the caller gave, verified once under the walk's keys.
  let supplied = verifyRewindAcknowledgements(undefined, PLATFORM_OPS_CHAIN_KEY, new Map(), null, true);
  supplied = { ...supplied, report: { ...supplied.report, applicability: 'skipped_no_input' } };
  const firstPlan = plans[0];
  if (suppliedSources.length > 0 && firstPlan !== undefined) {
    if (registry === null) verifyPlan(firstPlan, []);
    const reg = registry as { keys: KeyRegistry; signingSince: string | null } | null;
    if (reg !== null) supplied = verifyRewindAcknowledgements(suppliedSources.map((x) => x.item), PLATFORM_OPS_CHAIN_KEY, reg.keys, reg.signingSince, true);
  }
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
  const held = new Set(acknowledgements.map((a) => String(a.entryId).toLowerCase()));
  const extra = supplied.acknowledgements.filter((a) => !held.has(String(a.entryId).toLowerCase()));
  if (extra.length > 0) {
    acknowledgements = [...acknowledgements, ...extra];
    const fromPages = pageSources.length > 0;
    const what = fromPages && givenCount > 0
      ? 'carried on the pages (exportMetadata.acknowledgedRewinds) or given (acknowledgements)'
      : fromPages ? 'carried on the pages (exportMetadata.acknowledgedRewinds)' : 'given (acknowledgements)';
    const given = `${extra.length} acknowledgement${extra.length === 1 ? '' : 's'} ${what}, each verified from its own envelope; ${extra.length === 1 ? 'its' : 'their'} link in the platform-ops chain is established only by a dump of that chain.`;
    ackSource = {
      source: ackSource.source === 'none' ? (fromPages ? 'pages' : 'given') : ackSource.source,
      items: [...ackSource.items, ...extra.map((a) => ({ entryId: a.entryId, chainPosition: a.chainPosition, state: a.state, iat: a.iat }))],
      detail: ackSource.source === 'none' ? given : `${ackSource.detail} ${given}`,
    };
  }
  findings.push(...supplied.findings.map((f) => ({ code: f.code, page: 0, detail: f.detail })));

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
  const walkCaps: VerdictCap[] = [];
  if (!complete) {
    walkCaps.push({ reason: 'walk_not_read_to_end', detail: `The walk does not end at a null nextCursor, or shows a page missing: ${incomplete.join(' ')}` });
  }
  const chainSet = judgeUnheldChains({
    pages: read.map((r) => r.page),
    groups,
    listed,
    documents: documents.byChain,
    query,
    registry,
    judgedThroughIat,
    readTimeGiven,
    acknowledgements,
    holdsPlatformOps: ops !== undefined,
  });
  findings.push(...chainSet.findings);
  verdicts.push(...chainSet.verdicts);
  walkCaps.push(...chainSet.caps);
  // Options are refused the same way whether or not the walk holds an entry.
  if (chains.length === 0) verifyExportChain({ exportMetadata: { recordId: UUIDV7_ORIGIN, exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE' }, entries: [] }, options$, {});

  return {
    kind: 'bulk',
    ...walkResult({
      chains,
      findings,
      walk: { pages: read.length, entries, endsAtNullCursor: complete, incomplete, notes, order: read.map((r) => r.given), cursors },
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
        judgedThroughSource: judgedThroughIat === null ? null : readTimeGiven ? 'exportDate' : judgedThroughSourceOf(walkRead.latestSource),
        acknowledgements: ackSource,
        verdicts,
      }),
      unsignedFields: merged.unsignedFields,
      capped: walkCaps,
    }),
    chainSet: chainSet.report,
    suppliedAcknowledgements: supplied.report,
    serverStatement: { hashChainValid: read.map(({ page }) => (typeof page.chainMetadata.hashChainValid === 'boolean' ? page.chainMetadata.hashChainValid : null)) },
    query,
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The window either side of a key's validity the Server's clock may stray by; a checkpoint signed this close to a to bound may cover entries after it. */
const TO_BOUND_SKEW_SECONDS = 300;

/** A chain key's kind, from the uuid the checkpoints sign: a version-8 uuid is a derived schema-chain key (record ids are UUIDv7). */
function chainKindOf(chainKey: string): 'platform-ops' | 'schema' | 'record' {
  if (chainKey === PLATFORM_OPS_CHAIN_KEY) return 'platform-ops';
  return /^[0-9a-f]{8}-[0-9a-f]{4}-8/i.test(chainKey) ? 'schema' : 'record';
}

/**
 * Hold the listed checkpoints and anchor documents of chains the walk holds
 * no entry of to the walk's query.
 *
 * Whose chains the walk serves: a walk under a platform key (its pages carry
 * `bulkExports`, or it holds the platform-ops chain) serves every record
 * chain and the platform-ops chain; a walk under an org admin key (`bulkExport`)
 * serves that org's record chains, which an org admin's listing of
 * `GET /v1/audit-vault/checkpoints` names (a listing naming no platform-ops
 * checkpoint and one schema chain); schema chains are never in the bulk
 * export. A `recordId` filter serves that chain alone. The filters below
 * apply to every chain served, the platform-ops chain as much as a record
 * chain. Then each checkpoint:
 * under a `to` bound, one signed more than `TO_BOUND_SKEW_SECONDS` before it
 * is inside the query, one signed later cannot be placed; an `agentId` or
 * `from` filter, or a query the pages do not establish, places none.
 *
 * Inside the query, a listed checkpoint is judged as one above the last
 * position of a chain the walk holds whole would be (`judgeListedCheckpoints`
 * at last position 0), and an anchor document is compared as with a chain of
 * which nothing is held. One the walk cannot place: an acknowledgement that
 * accounts for it still does; otherwise the verdict reads at best
 * `unanchored`. A check this host refused to compute is one it cannot place.
 */
function judgeUnheldChains(input: {
  pages: readonly BulkExportPage[];
  groups: ReadonlyMap<string, unknown>;
  listed: Map<string, Array<{ row: VaultCheckpointRow; source: string }>> | null;
  documents: ReadonlyMap<string, AnchorDocumentInput[]>;
  query: BulkWalkQuery;
  registry: { keys: KeyRegistry; signingSince: string | null } | null;
  judgedThroughIat: number | null;
  readTimeGiven: boolean;
  acknowledgements: readonly RewindAcknowledgement[];
  holdsPlatformOps: boolean;
}): { report: BulkWalkChainSet; findings: ExportWalkFinding[]; verdicts: Array<AnchorVerdict & { chainKey: string | null }>; caps: VerdictCap[] } {
  const { listed, documents, query, registry } = input;
  const findings: ExportWalkFinding[] = [];
  const verdicts: Array<AnchorVerdict & { chainKey: string | null }> = [];
  const caps: VerdictCap[] = [];
  const missing = new Set<string>();
  const undecided = new Map<string, string>();
  const outside = new Map<string, string>();
  const keys = new Set<string>([...(listed?.keys() ?? []), ...documents.keys()].filter((k) => k !== '' && !input.groups.has(k)));
  if (listed === null && documents.size === 0) {
    return { report: { state: 'pages_only', detail: 'No checkpoint listing or anchor document was given, so the chains of the walk are the ones these pages hold: a chain whose every page is missing shows only where something signed names it.', missing: [], undecided: [], outside: [] }, findings, verdicts, caps };
  }

  // Whose chains the walk serves.
  const platformWalk = input.holdsPlatformOps || input.pages.some((p) => Array.isArray(p.bulkExports));
  const orgWalk = !platformWalk && input.pages.some((p) => isRecord(p.bulkExport));
  const listingRows = listed === null ? [] : [...listed.entries()];
  const schemaKeys = new Set(listingRows.map(([k]) => k).filter((k) => chainKindOf(k) === 'schema'));
  const platformListing = listingRows.some(([k, rows]) => k === PLATFORM_OPS_CHAIN_KEY || rows.some((r) => r.row.chain === 'admin')) || schemaKeys.size > 1;
  const orgListing = listed !== null && !platformListing;
  let walkOrg: string | null = null;
  for (const p of input.pages) {
    const c = decodeCursor(p.nextCursor);
    if (c !== null && typeof c['_org'] === 'string') { walkOrg = c['_org']; break; }
  }
  const listingOfAnotherOrg = orgListing && walkOrg !== null && schemaKeys.size === 1 && !schemaKeys.has(schemaCheckpointKey(walkOrg).toLowerCase());
  const filter = query.filter;
  const toMs = filter?.to != null ? rfc3339Ms(filter.to) : NaN;

  /** Where one chain stands before any one checkpoint's time is read. */
  const chainPlace = (chainKey: string): { place: 'in' | 'out' | 'undecided'; why: string } => {
    const kind = chainKindOf(chainKey);
    if (kind === 'schema') return { place: 'out', why: 'a schema chain, which the bulk export does not serve' };
    if (!query.established || filter === null) return { place: 'undecided', why: 'the pages do not establish the walk\'s query' };
    if (filter.recordId !== null) {
      return chainKey === filter.recordId.toLowerCase() ? { place: 'in', why: '' } : { place: 'out', why: `the walk's query reads record ${filter.recordId} alone` };
    }
    if (kind === 'platform-ops' && !platformWalk) {
      return orgWalk ? { place: 'out', why: 'the platform-ops chain, which a walk under an org admin key does not serve' } : { place: 'undecided', why: 'the pages do not show whether the walk was read under a platform key, which serves the platform-ops chain' };
    }
    if (!platformWalk) {
      if (!orgListing) return { place: 'undecided', why: 'the walk is not shown to be under a platform key, and the listing given is not one org\'s, so whether the walk serves this chain is not established' };
      if (listingOfAnotherOrg) return { place: 'undecided', why: 'the listing given is of another org than the walk' };
      if (!listed?.has(chainKey)) return { place: 'undecided', why: 'an anchor document of a chain the org listing does not name, which may be another org\'s' };
    }
    if (filter.agentId !== null) return { place: 'undecided', why: `the walk's query reads entries of agent ${filter.agentId} alone, and the pages do not show whose this chain's are` };
    if (filter.from !== null) return { place: 'undecided', why: `the walk's query reads entries written from ${filter.from}, and a checkpoint does not say when the entries it signs were written` };
    return { place: 'in', why: '' };
  };
  /** One checkpoint, by its signed iat, under a to bound. */
  const timePlace = (iat: number | null): { place: 'in' | 'undecided'; why: string } => {
    if (Number.isNaN(toMs)) return { place: 'in', why: '' };
    if (iat !== null && (iat + TO_BOUND_SKEW_SECONDS) * 1000 < toMs) return { place: 'in', why: '' };
    return { place: 'undecided', why: `the walk's query reads entries written before ${String(filter?.to)}, and the checkpoint was signed at iat ${String(iat)}, too close to it or after it to tell whether it signs entries the query leaves out` };
  };

  for (const chainKey of keys) {
    const place = chainPlace(chainKey);
    const rows = listed?.get(chainKey) ?? [];
    const docs = documents.get(chainKey) ?? [];
    if (place.place === 'out') {
      outside.set(chainKey, place.why);
      for (const d of docs) verdicts.push({ chainKey, kind: 'not_comparable', reason: 'chain_not_held', source: d.source, ...(d.objectKey !== undefined ? { objectKey: d.objectKey } : {}), position: null, iat: null, keyId: null, unsignedDisagreements: [], detail: `${d.source}: a checkpoint of chain ${chainKey}, which the walk holds no entry of: ${place.why}.` });
      continue;
    }
    if (registry === null) {
      undecided.set(chainKey, 'the walk holds no entry, so no key was read to verify its checkpoints under');
      continue;
    }
    // Split by each checkpoint's time under a to bound.
    const split = <T>(items: readonly T[], iatOf: (t: T) => number | null): { inside: T[]; unplaced: T[]; why: string } => {
      const inside: T[] = [];
      const unplaced: T[] = [];
      let why = place.why;
      for (const it of items) {
        const t = place.place === 'in' ? timePlace(iatOf(it)) : { place: 'undecided' as const, why: place.why };
        if (t.place === 'in') inside.push(it);
        else { unplaced.push(it); why = t.why; }
      }
      return { inside, unplaced, why };
    };
    const rowIat = (r: { row: VaultCheckpointRow }): number | null => (typeof r.row.coseSign1 === 'string' ? decodeSignedClaim(Buffer.from(r.row.coseSign1, 'base64'))?.iat ?? null : null);
    const rowSplit = split(rows, rowIat);
    const docSplit = split(docs, anchorDocumentIat);
    const view = { firstHeld: 1, lastHeld: 0, tipEstablished: true, judgedThroughIat: input.judgedThroughIat, readTimeGiven: input.readTimeGiven };
    const refused = (code: string): boolean => code === 'CHAIN_UNSUPPORTED_ALGORITHM';
    let unplacedHere = false;

    // Listed checkpoints.
    for (const [part, list] of [['in', rowSplit.inside], ['undecided', rowSplit.unplaced]] as const) {
      if (list.length === 0) continue;
      const judged = judgeListedCheckpoints(chainKey, list, [], registry.keys, registry.signingSince, view);
      if (part === 'in') for (const c of judged.capped) caps.push({ reason: 'read_time_not_given', detail: c });
      else if (judged.capped.length > 0) unplacedHere = true;
      for (const f of judged.findings) {
        if (part === 'in' && !refused(f.code)) {
          if (f.code === 'CHECKPOINT_ROW_MISSING' || f.code === 'ANCHOR_CHAIN_CUT') missing.add(chainKey);
          findings.push({ code: f.code, page: 0, detail: `${f.detail} The walk holds no entry of chain ${chainKey}, and its query serves it.` });
        } else unplacedHere = true;
      }
    }
    // Anchor documents.
    for (const [part, list] of [['in', docSplit.inside], ['undecided', docSplit.unplaced]] as const) {
      if (list.length === 0) continue;
      const cmp = compareCheckpointAnchors(list, { chainKey, entries: [], lastEntryPosition: null, judgedThroughIat: input.judgedThroughIat, readTimeGiven: input.readTimeGiven }, registry.keys, input.acknowledgements);
      // On a chain the walk cannot place, what holds the verdict is that, not the read time.
      if (part === 'in') for (const c of cmp.capped) caps.push({ reason: 'read_time_not_given', detail: c });
      for (const v of cmp.verdicts) {
        const unplaced = v.kind === 'disagree'
          || (v.kind === 'not_comparable' && (v.reason === 'no_read_time' || (v.reason === 'signed_after_read' && !input.readTimeGiven)));
        if (unplaced && part === 'undecided') {
          unplacedHere = true;
          verdicts.push({ chainKey, kind: 'not_comparable', reason: 'chain_not_held', source: v.source, ...(v.objectKey !== undefined ? { objectKey: v.objectKey } : {}), position: v.position, iat: v.iat, keyId: v.keyId, unsignedDisagreements: v.unsignedDisagreements, detail: `${v.source}: a checkpoint of chain ${chainKey}, which the walk holds no entry of, and which the walk cannot place inside or outside its query (${docSplit.why}); were it inside, ${v.detail.replace(/^[^:]*: /, '')}` });
        } else {
          verdicts.push({ ...v, chainKey });
        }
      }
      for (const f of cmp.findings) {
        if (part === 'in' && !refused(f.code)) {
          if (f.code === 'CHECKPOINT_ROW_MISSING' || f.code === 'ANCHOR_CHAIN_CUT') missing.add(chainKey);
          findings.push({ code: f.code, page: 0, detail: `${f.detail} The walk holds no entry of chain ${chainKey}, and its query serves it.` });
        } else unplacedHere = true;
      }
    }
    if (unplacedHere) undecided.set(chainKey, rowSplit.unplaced.length > 0 ? rowSplit.why : docSplit.unplaced.length > 0 ? docSplit.why : 'a check of its checkpoint this host could not compute');
  }
  for (const [chainKey, why] of undecided) {
    caps.push({ reason: 'chain_set_undecided', detail: `The walk holds no entry of chain ${chainKey}, and a checkpoint signs entries of it that the walk cannot place inside or outside its query: ${why}.` });
  }
  const state: BulkWalkChainSet['state'] = undecided.size > 0 ? 'undecided' : 'held_to_listing';
  const counted = keys.size;
  const detail = state === 'undecided'
    ? `${undecided.size} of the ${counted} chain${counted === 1 ? '' : 's'} named by a listed checkpoint or anchor document that the walk holds no entry of could not be placed inside or outside the walk's query, so the set of chains the walk holds is not established.`
    : missing.size > 0
      ? `${missing.size} chain${missing.size === 1 ? '' : 's'} inside the walk's query ${missing.size === 1 ? 'has' : 'have'} a signed checkpoint and no entry in the walk: the walk left ${missing.size === 1 ? 'it' : 'them'} out.`
      : counted === 0
        ? 'Every chain named by a listed checkpoint or anchor document is one the walk holds.'
        : `Every chain named by a listed checkpoint or anchor document that the walk holds no entry of is outside its query, or has no checkpoint signed before the read (${counted} chain${counted === 1 ? '' : 's'}).`;
  return {
    report: {
      state,
      detail,
      missing: [...missing],
      undecided: [...undecided].map(([chainKey, reason]) => ({ chainKey, reason })),
      outside: [...outside].map(([chainKey, reason]) => ({ chainKey, reason })),
    },
    findings,
    verdicts,
    caps,
  };
}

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
