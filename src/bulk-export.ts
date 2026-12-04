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
 * so its chains are slices too; the bound is read from the walk's cursors,
 * and a walk of one page carries none. A missing position inside the run is
 * CHAIN_POSITION_GAP, as on a record export.
 */
import { signedRecordId, verifyExportChain, type RecordAuditExportInput, type VerifyExportOptions } from './audit-export.js';
import { PLATFORM_OPS_CHAIN_KEY } from './history-seal.js';
import { assertKnownOptions } from './options.js';
import { deepEqual } from './primitives.js';
import {
  assertExportDate,
  capSlice,
  chainOptions,
  decodeCursor,
  entryOfRow,
  isRecord,
  mergePageMetadata,
  positionRange,
  readPages,
  walkResult,
  type BulkExportPage,
  type ExportChainResult,
  type ExportPageRow,
  type ExportWalkFinding,
  type ExportWalkInput,
  type ExportWalkResultBase,
} from './export-pages.js';

export interface VerifyBulkExportOptions extends Omit<VerifyExportOptions, 'expectedEntryCount'> {
  /**
   * When the last page of the walk was read (RFC 3339). Bulk pages state no
   * read time. A batched entry that carries no inclusion proof is read as
   * waiting for its batch head when it was written within
   * `BATCH_PENDING_GRACE_SECONDS` before this instant, and fails
   * BATCH_UNATTESTED when written earlier. Without it every such entry fails
   * BATCH_UNATTESTED, as on a record export that states no read time, and
   * `readTime.undated` lists them. Every page was read at or before the last,
   * so the last page's time excuses no entry its own page's time would not.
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
}

const OPTIONS = ['publicKeys', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'distrustedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'exportDate'] as const satisfies ReadonlyArray<keyof VerifyBulkExportOptions>;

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
  const read = readPages<BulkExportPage>(pages, 'bulk', 'verifyBulkExport');
  if (read.length === 0) throw new TypeError('verifyBulkExport: the input holds no page.');
  const merged = mergePageMetadata(read.map((r) => r.page));
  const findings: ExportWalkFinding[] = [...merged.findings];
  const incomplete: string[] = [];
  const notes: string[] = [];

  // The rows, each once, by chain in the order the walk first reaches it.
  const byId = new Map<string, { row: ExportPageRow; page: number }>();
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

  const chains: ExportChainResult[] = [];
  const options$ = chainOptions(options);
  for (const [chainKey, group] of groups) {
    const rows = [...group.values()];
    const range = positionRange(rows);
    const start = range?.first ?? 1;
    const tip = !complete
      ? 'The walk is not established as complete (see walk.incomplete), so the chain\'s tip is not established.'
      : upTo !== null
        ? `The query reads entries written up to ${upTo} (its to filter, carried in the walk's cursors), so the chain's tip is not established.`
        : null;
    const sliceReason = start > 1
      ? `The walk holds positions ${start} to ${range?.last ?? start} of this chain; ${start === 2 ? 'position 1 is' : `positions 1 to ${start - 1} are`} not in it (a from filter, or a walk begun past its first page).${tip === null ? '' : ` ${tip}`}`
      : tip ?? undefined;
    const startRow = rows.find((r) => r.chainPosition === start);
    const doc: RecordAuditExportInput = {
      exportMetadata: {
        ...merged.meta,
        recordId: rows[0]?.recordId ?? chainKey,
        ...(options.exportDate !== undefined ? { exportDate: options.exportDate } : {}),
      },
      entries: rows.map(entryOfRow),
      verificationGuide: { unsignedFields: merged.unsignedFields },
    };
    const result = verifyExportChain(doc, options$, {
      ...(start > 1 || tip !== null ? { slice: { startPosition: start, previousHash: start > 1 && typeof startRow?.previousHash === 'string' ? startRow.previousHash : null, openEnd: tip !== null } } : {}),
      identity: (list) => recordChainIdentity(doc.exportMetadata.recordId, list),
    });
    chains.push({
      chainKey: doc.exportMetadata.recordId,
      chain: chainKey === PLATFORM_OPS_CHAIN_KEY ? 'platform-ops' : 'record',
      firstPosition: range?.first ?? 0,
      lastPosition: range?.last ?? 0,
      extent: sliceReason === undefined ? 'whole' : 'slice',
      ...(sliceReason !== undefined ? { sliceReason } : {}),
      result: sliceReason === undefined ? result : capSlice(result),
    });
  }
  // Options are refused the same way whether or not the walk holds an entry.
  if (chains.length === 0) verifyExportChain({ exportMetadata: { recordId: UUIDV7_ORIGIN, exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE' }, entries: [] }, options$, {});

  return {
    kind: 'bulk',
    ...walkResult({
      chains,
      findings,
      walk: { pages: read.length, entries, complete, incomplete, notes },
      readTime: { exportDate: options.exportDate ?? null, source: options.exportDate !== undefined ? 'option' : null },
      unsignedFields: merged.unsignedFields,
    }),
    serverStatement: { hashChainValid: read.map(({ page }) => (typeof page.chainMetadata.hashChainValid === 'boolean' ? page.chainMetadata.hashChainValid : null)) },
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
