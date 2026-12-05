/**
 * Verify a walk of the schema-chain export,
 * `GET /v1/audit-vault/schema-chain/export`: every page of one org's
 * schema-registry chain (or the Server-wide one), from the first to the one
 * whose `nextCursor` is null.
 *
 * The chain is signed, linked and batched as a record chain is, under the
 * checkpoint key derived from its org id, so it is verified as a record
 * export of its entries is, with that key as the chain id. Two things are
 * held beside that: each entry is a schema-registry entry (entry type,
 * predicate type, signed outcome, subject) of the org the chain belongs to,
 * by the org id each entry signs, and the stated `checkpointKey` is the one
 * derived from the stated org id. One page's checkpoint block is taken whole
 * (the first page's, read with the chain's length the walk is held to).
 *
 * A walk that does not start at position 1, or does not reach its end, is a
 * slice: its entries are verified, it is held to no count or checkpoint
 * outside the positions it holds, and its verdict reads at best `unanchored`.
 *
 * A batched entry served without a proof is judged against the read time of
 * its own page (`exportMetadata.exportDate`), as on a bulk walk.
 */
import { createHash } from 'node:crypto';
import { decode as cborDecode } from 'cborg';
import type { AnchorVerdict } from './anchors.js';
import { verifyExportChain, type ChainReading, type RecordAuditExportInput, type VerifyExportOptions, type VerifyExportResult } from './audit-export.js';
import { STRICT_CBOR_DECODE } from './cbor-strict.js';
import { rfc3339Ms } from './instant.js';
import { assertKnownOptions } from './options.js';
import { decodeCoseSign1, deepEqual, sha256HexString } from './primitives.js';
import {
  assertExportDate,
  capSlice,
  chainOptions,
  cursorLinkReasons,
  cursorsStated,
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
  type ExportChainResult,
  type ExportPageRow,
  type ExportWalkFinding,
  type ExportWalkInput,
  type ExportWalkResultBase,
  type SchemaChainExportPage,
  assertWalkReadAfterSigned,
  pageReadTimeFindings,
} from './export-pages.js';
import {
  assertWalkAnchorDocuments,
  chainNotHeldVerdict,
  groupAnchorDocuments,
  judgedThroughOf,
  judgedThroughSourceOf,
  readCheckpointPages,
  walkAnchorsReport,
  type WalkAcknowledgements,
  type WalkAnchorsReport,
} from './walk-anchors.js';
import { listedEnvelopeShas, type ChainHeldTo, type VaultCheckpointsPage } from './walk-checkpoints.js';

export interface VerifySchemaChainExportOptions extends Pick<VerifyExportOptions, 'publicKeys' | 'requireKeyId' | 'requireSuppliedKeys' | 'trustAnchors' | 'distrustedKeys' | 'agentKeys' | 'federationKeys' | 'allowAfterRetirement' | 'expectedEntryCount'> {
  /**
   * Anchor documents from the Server's anchor bucket, compared with the
   * chain as on a record export. On a walk that applies the first page's
   * `checkpointEvidence`, anchors are judged through its
   * `anchorsJudgedThroughIat` and its `acknowledgedRewinds` account for what
   * they cover; otherwise through the walk's read time (`readTime.exportDate`,
   * the latest page read time) less one second, with no acknowledgement in
   * reach. On a slice, an anchor outside the run the walk
   * holds reads `chain_held_in_part`. A document of another chain reads
   * `chain_not_held`.
   */
  anchorDocuments?: VerifyExportOptions['anchorDocuments'];
  /**
   * Pages of `GET /v1/audit-vault/checkpoints`; the rows filed under the
   * chain's checkpoint key are held to it as `VerifyBulkExportOptions.checkpoints` describes.
   */
  checkpoints?: ReadonlyArray<VaultCheckpointsPage>;
  /**
   * When the last page of the walk was read (RFC 3339). Anchors and listed
   * checkpoints are judged through it, less one second, in place of the
   * first page's `anchorsJudgedThroughIat` and the pages' own read times,
   * none of which is signed; see `VerifyBulkExportOptions.exportDate`. For
   * batched entries it dates the pages that state no read time of their own
   * (`exportMetadata.exportDate`, which a Server from 4.0.0 writes on every
   * page); a page that states none, with no option, is dated by the latest
   * `chainMetadata.checkpointEvidence.evidenceReadAt` the pages state.
   */
  exportDate?: string;
  /** Acknowledgements of lost history the walk does not carry; see `VerifyExportOptions.acknowledgements`. */
  acknowledgements?: VerifyExportOptions['acknowledgements'];
}

/** The result of `verifySchemaChainExport`. */
export interface VerifySchemaChainExportResult extends ExportWalkResultBase {
  kind: 'schema-chain';
  /**
   * The org the chain belongs to: the org id its entries sign
   * (`orgIdSource: 'signed'`), null for the Server-wide chain. On a walk
   * whose entries sign none, the one `chainMetadata.orgId` states.
   */
  orgId: string | null;
  orgIdSource: 'signed' | 'stated';
  /** The checkpoint key derived from `orgId`: the chain id its checkpoints, batch leaves and history-seal leaves carry. */
  checkpointKey: string;
  /**
   * What the Server stated on the walk's first page about the whole chain
   * (`chainIntegrity`, `chainIntegrityReason`, `brokenAtPosition`), and the
   * chain length the walk began at (`total`). Unsigned, and no part of the
   * verdict; null where the first page states none.
   */
  serverStatement: { chainIntegrity: boolean | null; chainIntegrityReason: string | null; brokenAtPosition: number | null; total: number | null };
}

const OPTIONS = ['publicKeys', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'distrustedKeys', 'agentKeys', 'federationKeys', 'allowAfterRetirement', 'expectedEntryCount', 'anchorDocuments', 'checkpoints', 'exportDate', 'acknowledgements'] as const satisfies ReadonlyArray<keyof VerifySchemaChainExportOptions>;

const SCHEMA_CHECKPOINT_NAMESPACE = 'agledger:schema-chain-checkpoint:v1';

const SCHEMA_EVENT_PREDICATE = 'https://agledger.ai/predicates/schema-event/v1';

/**
 * The payload keys of a schema-chain entry the signed schema-event predicate
 * carries, each under the first of its names the payload holds: `orgId` as
 * org_id, the schema type, version and manifest digest under any of their
 * names, and `source`; with `on_behalf_of` and `traceparent`, which the
 * envelope carries.
 */
const SIGNED_PAYLOAD_KEYS: ReadonlyArray<readonly string[]> = [
  ['orgId'],
  ['type', 'schemaType', 'schema_type'],
  ['version', 'schemaVersion', 'schema_version'],
  ['manifestDigest', 'manifest_digest'],
  ['source'],
  ['on_behalf_of'],
  ['traceparent'],
];

/**
 * The payload keys the Server writes on each schema-chain entry type that
 * nothing signs: the registry's own bookkeeping, kept in the row's payload
 * and not in the predicate. Listed in `unsignedProjectionFields` as
 * `payload.<key>`, so the report says a change to one is not detected.
 */
const UNSIGNED_PAYLOAD_KEYS: Readonly<Record<string, ReadonlySet<string>>> = {
  SCHEMA_REGISTERED: new Set(['publisherId', 'compatibility', 'registeredBy']),
  SCHEMA_IMPORTED: new Set(['publisherId', 'importedBy']),
  SCHEMA_DIGEST_MISMATCH: new Set(['publisherId', 'peerDigest', 'localDigest', 'peerHubId', 'recordId', 'operation']),
};

/**
 * A schema-chain row's payload keys outside what the entry signs and what the
 * Server writes unsigned on its entry type: a key added to the payload, or a
 * second name of a signed field beside the one the predicate reads.
 */
function unexpectedPayloadKeys(entryType: string, payload: Record<string, unknown>): string[] {
  const allowed = new Set(UNSIGNED_PAYLOAD_KEYS[entryType] ?? []);
  for (const names of SIGNED_PAYLOAD_KEYS) {
    const used = names.find((n) => payload[n] !== undefined && payload[n] !== null) ?? names.find((n) => n in payload);
    if (used !== undefined) allowed.add(used);
  }
  return Object.keys(payload).filter((k) => !allowed.has(k));
}

/** The `payload.<key>` names of the unsigned payload keys the rows carry. */
function unsignedPayloadFields(rows: readonly ExportPageRow[]): string[] {
  const out = new Set<string>();
  for (const row of rows) {
    const known = typeof row.entryType === 'string' ? UNSIGNED_PAYLOAD_KEYS[row.entryType] : undefined;
    if (known === undefined || !isRecord(row.payload)) continue;
    for (const k of Object.keys(row.payload)) if (known.has(k)) out.add(`payload.${k}`);
  }
  return [...out].sort();
}

const OUTCOME: Readonly<Record<string, string>> = {
  SCHEMA_REGISTERED: 'REGISTERED',
  SCHEMA_IMPORTED: 'IMPORTED',
  SCHEMA_DIGEST_MISMATCH: 'DIGEST_MISMATCH',
};

/**
 * The uuid a schema chain's checkpoints, batch leaves and history-seal leaves
 * are filed under, derived from the org id (null for the Server-wide chain):
 * the first 16 bytes of sha256(`agledger:schema-chain-checkpoint:v1|<org id
 * or __platform__>`), with the version nibble 8 and the RFC 4122 variant.
 */
export function schemaCheckpointKey(orgId: string | null): string {
  const bytes = createHash('sha256').update(`${SCHEMA_CHECKPOINT_NAMESPACE}|${orgId ?? '__platform__'}`, 'utf8').digest().subarray(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x80;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Verify a walk of the schema-chain export offline.
 *
 * `pages` is the walk in page order: parsed JSON pages, or the NDJSON text
 * of each page, or one string holding the NDJSON of every page. A single
 * page is read as a walk of one.
 *
 * Throws `TypeError` when the input is not schema-chain export pages (a bulk
 * export page names `verifyBulkExport`), when its pages name different
 * chains, and on a malformed option. A malformed entry is a failure on the
 * chain, never a throw. `expectedEntryCount` holds the chain's length as on a
 * record export; on a walk read as a slice it holds nothing, and
 * `walk.notes` says so.
 */
export function verifySchemaChainExport(
  pages: ExportWalkInput<SchemaChainExportPage>,
  options: VerifySchemaChainExportOptions = {},
): VerifySchemaChainExportResult {
  assertKnownOptions('verifySchemaChainExport', options, OPTIONS);
  assertExportDate('verifySchemaChainExport', options.exportDate);
  assertWalkAnchorDocuments('verifySchemaChainExport', options.anchorDocuments);
  const listed = readCheckpointPages('verifySchemaChainExport', options.checkpoints);
  const read = readPages<SchemaChainExportPage>(pages, 'schema-chain', 'verifySchemaChainExport');
  const first = read[0]?.page;
  if (first === undefined) throw new TypeError('verifySchemaChainExport: the input holds no page.');
  assertWalkReadAfterSigned('verifySchemaChainExport', options.exportDate, read.map((r) => r.page));
  const statedOrgId = typeof first.chainMetadata.orgId === 'string' ? first.chainMetadata.orgId : null;
  read.forEach(({ page }, i) => {
    const orgId = typeof page.chainMetadata.orgId === 'string' ? page.chainMetadata.orgId : null;
    if ((orgId ?? '').toLowerCase() !== (statedOrgId ?? '').toLowerCase()) {
      throw new TypeError(`verifySchemaChainExport: page ${i + 1} is of the schema chain of ${orgId === null ? 'the Server-wide registrations' : `org ${orgId}`}, and page 1 of ${statedOrgId === null ? 'the Server-wide registrations' : `org ${statedOrgId}`}: verify each chain's walk on its own.`);
    }
  });
  const merged = mergePageMetadata(read.map((r) => r.page));
  const findings: ExportWalkFinding[] = [...merged.findings, ...pageReadTimeFindings(read.map((r) => r.page))];
  const incomplete: string[] = [];
  const notes: string[] = [];

  const derivedStated = schemaCheckpointKey(statedOrgId);
  read.forEach(({ page }, i) => {
    const stated = page.chainMetadata.checkpointKey;
    if (typeof stated !== 'string' || stated.toLowerCase() !== derivedStated) {
      findings.push({
        code: 'CHAIN_PAYLOAD_BINDING_MISMATCH',
        page: i + 1,
        detail: `Page ${i + 1} states checkpointKey ${JSON.stringify(stated ?? null)}, and the key derived from its orgId ${JSON.stringify(statedOrgId)} is ${derivedStated}: the unsigned metadata was edited.`,
      });
    }
  });

  // The rows, each once, in walk order, with the page each was served on.
  const rows: ExportPageRow[] = [];
  const rowPage: number[] = [];
  const byId = new Map<string, { row: ExportPageRow; page: number }>();
  const byPosition = new Map<number, ExportPageRow>();
  // The offset the walk's first page was read at: the position before its
  // first row, so a walk begun past the first page is held to its own start.
  const firstAt = read[0]?.page.data[0]?.chainPosition;
  let held = Number.isSafeInteger(firstAt) && (firstAt as number) >= 1 ? (firstAt as number) - 1 : 0;
  const walkTotal = typeof first.total === 'number' ? first.total : null;
  const chainScope = statedOrgId ?? 'server-wide';
  read.forEach(({ page }, i) => {
    const n = i + 1;
    for (const row of page.data) {
      held++;
      const id = typeof row.id === 'string' ? row.id.toLowerCase() : null;
      if (id !== null) {
        const seen = byId.get(id);
        if (seen !== undefined) {
          if (deepEqual(seen.row, row)) incomplete.push(`Entry ${row.id} is on page ${seen.page} and on page ${n}: the pages overlap, so they are not one walk.`);
          else findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `Entry ${row.id} on page ${n} differs from the entry with that id on page ${seen.page}.` });
          continue;
        }
        byId.set(id, { row, page: n });
      }
      if (Number.isSafeInteger(row.chainPosition)) {
        const other = byPosition.get(row.chainPosition as number);
        if (other !== undefined) {
          findings.push({ code: 'EXPORT_PAGE_CONFLICT', page: n, detail: `The chain holds two different entries at position ${String(row.chainPosition)}: ${String(other.id)} and ${String(row.id)}.` });
          continue;
        }
        byPosition.set(row.chainPosition as number, row);
      }
      rows.push(row);
      rowPage.push(i);
    }

    const last = i === read.length - 1;
    const ends = page.nextCursor === null && page.hasMore !== true;
    if ((page.hasMore === true && page.nextCursor === null) || (page.hasMore === false && page.nextCursor !== null)) {
      incomplete.push(`Page ${n} states hasMore ${String(page.hasMore)} with nextCursor ${page.nextCursor === null ? 'null' : 'set'}; the Server sets nextCursor exactly when more entries follow.`);
    }
    if (!last && ends) {
      incomplete.push(`Page ${n} ends the walk (nextCursor null), and ${read.length - n} more page${read.length - n === 1 ? '' : 's'} follow${read.length - n === 1 ? 's' : ''} it: they are not one walk.`);
    }
    if (last && !ends) incomplete.push('The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk.');
    if (walkTotal !== null && typeof page.total === 'number' && page.total !== walkTotal) {
      incomplete.push(`Page ${n} states the walk began with ${page.total} entries, and page 1 ${walkTotal}: the pages are not one walk.`);
    }
    if (typeof page.nextCursor === 'string') {
      const cursor = decodeCursor(page.nextCursor);
      if (cursor === null || typeof cursor['offset'] !== 'number') {
        notes.push(`Page ${n}'s nextCursor does not decode as the Server's offset cursor, so it was not compared with the entries read through page ${n}.`);
      } else {
        if (cursor['offset'] !== held) incomplete.push(`Page ${n}'s nextCursor resumes at offset ${String(cursor['offset'])}, and the pages through page ${n} end at offset ${held}: the pages are not one walk.`);
        if (cursor['_schemaChain'] !== undefined && cursor['_schemaChain'] !== chainScope) {
          incomplete.push(`Page ${n}'s nextCursor belongs to the walk of ${JSON.stringify(cursor['_schemaChain'])}, not of ${JSON.stringify(chainScope)}.`);
        }
      }
    }
  });

  incomplete.push(...cursorLinkReasons(read.map((r) => r.page as unknown as Record<string, unknown>), notes));
  const cursors = cursorsStated(read.map((r) => r.page as unknown as Record<string, unknown>));
  const range = positionRange(rows);
  const start = range?.first ?? 1;
  // Any reason but a late start leaves the chain's tip unestablished.
  const tipOpen = incomplete.length > 0;
  if (start > 1) incomplete.push(`The walk starts at position ${start}, not at the chain's first entry: the pages before it are not here.`);
  const complete = incomplete.length === 0;

  // The org the entries sign, which the chain is filed under.
  const signedOrg = rows.map(signedOrgOf).find((o) => o !== undefined);
  const orgId = signedOrg !== undefined ? signedOrg : statedOrgId;
  const checkpointKey = schemaCheckpointKey(orgId);

  const pageReads = read.map(({ page }) => page.chainMetadata.checkpointEvidence?.['evidenceReadAt']).filter((t): t is string => typeof t === 'string' && !Number.isNaN(rfc3339Ms(t)));
  const latestRead = pageReads.length === 0 ? null : pageReads.reduce((a, b) => (rfc3339Ms(b) > rfc3339Ms(a) ? b : a));
  const readTimes = pageReadTimes(read.map((r) => r.page), options.exportDate, notes, latestRead === null ? null : { exportDate: latestRead, source: 'checkpoint_evidence' });
  if (options.exportDate !== undefined && readTimes.every((t) => t.source === 'pages')) {
    notes.push(`exportDate ${options.exportDate} was given, and every page states its own read time (exportMetadata.exportDate): each page was read at its own.`);
  }
  const walkRead = latestReadTime(readTimes);
  const exportDate = walkRead.exportDate;
  const rowReadTimes = rowPage.map((n) => readTimes[n] ?? { exportDate: null, source: null });

  const chains: ExportChainResult[] = [];
  let options$: VerifyExportOptions = chainOptions(options);
  const documents = groupAnchorDocuments(options.anchorDocuments);
  // The caller's read time first: the pages' own, and the block's, are unsigned.
  const readTimeGiven = options.exportDate !== undefined;
  const walkJudged = judgedThroughOf(readTimeGiven ? options.exportDate : exportDate);
  const verdicts: Array<AnchorVerdict & { chainKey: string | null }> = documents.unreadable.map((v) => ({ ...v, chainKey: null }));
  let judgedThroughIat = walkJudged;
  let judgedThroughSource: WalkAnchorsReport['judgedThroughSource'] = walkJudged === null ? null : readTimeGiven ? 'exportDate' : judgedThroughSourceOf(walkRead.latestSource);
  let acknowledgements: WalkAcknowledgements = { source: 'none', items: [], detail: 'The walk applies no checkpointEvidence block, so no acknowledgement of lost history is in reach and none accounts for a disagreement.' };
  if (rows.length > 0) {
    const slice = !complete;
    const cm = first.chainMetadata;
    // A slice is held to the checkpoint block only when it holds both the
    // checkpoint's position and the tip the block was read at.
    const checkpointAt = cm.checkpointEvidence?.checkpoint?.chainPosition;
    const tipAt = cm.checkpointEvidence?.lastEntryPosition;
    const evidenceHeld = typeof checkpointAt === 'number' && range !== null && checkpointAt >= range.first
      && (typeof tipAt !== 'number' || tipAt <= range.last);
    if (slice && !evidenceHeld && cm.checkpointEvidence !== undefined && cm.checkpointEvidence !== null) {
      notes.push('chainMetadata.checkpointEvidence was not applied: the walk holds a slice of the chain that does not reach both the checkpoint\'s position and the tip the block was read at.');
    }
    if (slice && options$.expectedEntryCount !== undefined) {
      const { expectedEntryCount: _count, ...rest } = options$;
      options$ = rest;
      notes.push('expectedEntryCount was not applied: the walk holds a slice of the chain, not the whole chain.');
    }
    const doc: RecordAuditExportInput = {
      exportMetadata: {
        ...merged.meta,
        recordId: checkpointKey,
        // The first page's block, taken whole: read before that page read the
        // whole chain, so the chain at the walk's start holds its position.
        ...(slice
          ? (evidenceHeld ? { checkpointEvidence: cm.checkpointEvidence } : {})
          : {
              ...(cm.checkpointEvidence !== undefined ? { checkpointEvidence: cm.checkpointEvidence } : {}),
              ...(cm.expectedEntries !== undefined ? { expectedEntries: cm.expectedEntries } : {}),
              ...(walkTotal !== null ? { totalEntries: walkTotal } : {}),
            }),
      },
      entries: rows.map(entryOfRow),
      verificationGuide: { unsignedFields: merged.unsignedFields },
    };
    const startHash = byPosition.get(start)?.previousHash;
    const startLink = typeof startHash === 'string' ? startHash : null;
    const first$ = range?.first ?? 0;
    const last$ = range?.last ?? 0;
    const sliceReason = slice
      ? [
          start > 1 ? `The walk holds positions ${start} to ${range?.last ?? start}; ${start === 2 ? 'position 1 is' : `positions 1 to ${start - 1} are`} not in it.` : null,
          tipOpen ? 'The walk does not end at a null nextCursor, or shows a page missing (see walk.incomplete), so the chain\'s tip is not established.' : null,
        ].filter((x) => x !== null).join(' ')
      : undefined;
    const evidence = doc.exportMetadata.checkpointEvidence;
    const blockJudged = isRecord(evidence) && typeof evidence['anchorsJudgedThroughIat'] === 'number' && Number.isSafeInteger(evidence['anchorsJudgedThroughIat'])
      ? evidence['anchorsJudgedThroughIat']
      : null;
    if (blockJudged !== null && !readTimeGiven) {
      judgedThroughIat = blockJudged;
      judgedThroughSource = 'checkpointEvidence';
    }
    if (isRecord(evidence)) {
      acknowledgements = { source: 'checkpoint-evidence', items: [], detail: 'The acknowledgements of lost history are the ones the applied checkpointEvidence block lists; chains[0].result.acknowledgedRewinds reports each.' };
    }
    const rowsListed = listed?.get(checkpointKey) ?? [];
    let heldTo: ChainHeldTo = heldByPages(last$);
    const reading: ChainReading = {
      ...(slice ? { slice: { startPosition: start, previousHash: start > 1 ? startLink : null, openEnd: tipOpen } } : {}),
      entryReadTimes: rowReadTimes.map((t) => t.exportDate),
      identity: (list) => schemaChainIdentity(checkpointKey, statedOrgId, list),
      anchors: {
        judgedThroughIat: walkJudged,
        readTimeGiven,
        ...(sliceReason !== undefined ? { heldInPart: { ...(start > 1 ? { firstHeld: first$ } : {}), ...(tipOpen ? { lastHeld: last$ } : {}), reason: sliceReason } } : {}),
        checkpoints: listedEnvelopeShas(rowsListed),
      },
      ...(rowsListed.length > 0
        ? { listedCheckpoints: { rows: rowsListed, view: { firstHeld: first$, lastHeld: last$, tipEstablished: !tipOpen, judgedThroughIat: readTimeGiven ? walkJudged : blockJudged ?? walkJudged, readTimeGiven }, report: (h: ChainHeldTo) => { heldTo = h; } } }
        : {}),
    };
    const docs = documents.byChain.get(checkpointKey);
    const result: VerifyExportResult = verifyExportChain(doc, {
      ...options$,
      ...(docs !== undefined ? { anchorDocuments: docs } : {}),
      ...(options.acknowledgements !== undefined ? { acknowledgements: options.acknowledgements } : {}),
      ...(readTimeGiven ? { exportDate: options.exportDate } : {}),
    }, reading);
    for (const v of result.anchors.verdicts) verdicts.push({ ...v, chainKey: checkpointKey });
    // A run from position 1 that reaches a signed checkpoint is whole through it.
    const whole = !slice || (start === 1 && heldTo.by === 'signed_checkpoint');
    chains.push({
      chainKey: checkpointKey,
      chain: 'schema',
      firstPosition: first$,
      lastPosition: last$,
      extent: whole ? 'whole' : 'slice',
      ...(!whole && sliceReason !== undefined ? { sliceReason } : {}),
      heldTo,
      result: whole ? result : capSlice(result),
    });
  } else {
    // Options are refused the same way whether or not the walk holds an entry.
    verifyExportChain({ exportMetadata: { recordId: checkpointKey, exportFormatVersion: '2.0', canonicalization: 'RFC8949-CDE' }, entries: [] }, chainOptions(options), {});
  }

  for (const [chainKey, docs] of documents.byChain) {
    if (chainKey === checkpointKey && rows.length > 0) continue;
    for (const d of docs) verdicts.push(chainNotHeldVerdict(chainKey, d, chainKey === checkpointKey ? 'The walk holds no entry of it.' : 'A schema-chain walk holds one chain.'));
  }
  if (listed !== null) {
    const other = [...listed.entries()].filter(([key]) => key !== checkpointKey || rows.length === 0).reduce((sum, [, list]) => sum + list.length, 0);
    if (other > 0) notes.push(`${other} listed checkpoint${other === 1 ? ' is' : 's are'} filed under chains the walk holds no entry of, and ${other === 1 ? 'was' : 'were'} not compared.`);
  }

  const cm = first.chainMetadata;
  return {
    kind: 'schema-chain',
    ...walkResult({
      chains,
      findings,
      walk: { pages: read.length, entries: rows.length, endsAtNullCursor: complete, incomplete, notes, order: read.map((r) => r.given), cursors },
      readTime: {
        exportDate,
        source: walkRead.source,
        chains: chains.map((c) => {
          const chain = latestReadTime(rowReadTimes);
          return { chainKey: c.chainKey, exportDate: chain.exportDate, source: chain.source };
        }),
      },
      anchors: walkAnchorsReport({ given: (options.anchorDocuments?.length ?? 0) > 0, judgedThroughIat, judgedThroughSource, acknowledgements, verdicts }),
      unsignedFields: [...merged.unsignedFields, ...unsignedPayloadFields(rows)],
      capped: complete ? [] : [{ reason: 'walk_not_read_to_end', detail: `The walk does not end at a null nextCursor, or shows a page missing: ${incomplete.join(' ')}` }],
    }),
    orgId,
    orgIdSource: signedOrg !== undefined ? 'signed' : 'stated',
    checkpointKey,
    serverStatement: {
      chainIntegrity: typeof cm.chainIntegrity === 'boolean' ? cm.chainIntegrity : null,
      chainIntegrityReason: typeof cm.chainIntegrityReason === 'string' ? cm.chainIntegrityReason : null,
      brokenAtPosition: typeof cm.brokenAtPosition === 'number' ? cm.brokenAtPosition : null,
      total: walkTotal,
    },
  };
}

/** An entry's signed in-toto Statement, or null when the envelope does not decode. */
function signedStatement(coseSign1: unknown): Record<string, unknown> | null {
  if (typeof coseSign1 !== 'string') return null;
  const parts = decodeCoseSign1(Buffer.from(coseSign1, 'base64'));
  if (parts === null) return null;
  try {
    const statement: unknown = cborDecode(parts.payloadBstr, { ...STRICT_CBOR_DECODE, useMaps: false });
    return isRecord(statement) ? statement : null;
  } catch {
    return null;
  }
}

/** The org id an entry signs (`predicate.org_id`, a string or null), or undefined when it signs none. */
function signedOrgOf(row: ExportPageRow): string | null | undefined {
  const predicate = signedStatement(row.coseSign1)?.['predicate'];
  if (!isRecord(predicate) || !('org_id' in predicate)) return undefined;
  const org = predicate['org_id'];
  return typeof org === 'string' || org === null ? org : undefined;
}

/**
 * The schema chain's entries held to being its entries: no record id, a
 * schema-registry entry type whose outcome the entry signs, the schema-event
 * predicate and subject, and the org the chain belongs to, by the org id each
 * entry signs. The first disagreement is CHAIN_PAYLOAD_BINDING_MISMATCH at
 * its entry's position.
 */
function schemaChainIdentity(
  checkpointKey: string,
  statedOrgId: string | null,
  entries: ReadonlyArray<unknown>,
): { recordId: string; finding?: NonNullable<VerifyExportResult['brokenAt']> } {
  const same = (a: string | null, b: string | null): boolean => (a === null ? b === null : b !== null && a.toLowerCase() === b.toLowerCase());
  const label = (o: string | null): string => (o === null ? 'no org (the Server-wide chain)' : `org ${o}`);
  let chainOrg: { org: string | null; position: number } | undefined;
  for (const raw of entries) {
    if (!isRecord(raw)) continue;
    const position = typeof raw['chainPosition'] === 'number' ? raw['chainPosition'] : 0;
    const fail = (detail: string) => ({ recordId: checkpointKey, finding: { position, code: 'CHAIN_PAYLOAD_BINDING_MISMATCH' as const, detail } });
    if (raw['recordId'] !== null && raw['recordId'] !== undefined) {
      return fail(`The entry names record ${JSON.stringify(raw['recordId'])}; a schema-chain entry is on no record.`);
    }
    const entryType = raw['entryType'];
    const outcome = typeof entryType === 'string' ? OUTCOME[entryType] : undefined;
    if (outcome === undefined) return fail(`The entry is a ${JSON.stringify(entryType ?? null)} entry; a schema chain holds SCHEMA_REGISTERED, SCHEMA_IMPORTED and SCHEMA_DIGEST_MISMATCH entries only.`);
    const integrity = raw['integrity'];
    const statement = signedStatement(isRecord(integrity) ? integrity['coseSign1'] : undefined);
    // An envelope that does not decode fails the chain walk by itself.
    if (statement === null) continue;
    const predicate = statement['predicate'];
    if (statement['predicateType'] !== SCHEMA_EVENT_PREDICATE || !isRecord(predicate) || 'record_id' in predicate || !('org_id' in predicate)) {
      return fail(`The entry signs a ${JSON.stringify(statement['predicateType'] ?? null)} statement, not a schema-registry event (${SCHEMA_EVENT_PREDICATE}).`);
    }
    if (predicate['outcome'] !== outcome) {
      return fail(`The entry is a ${String(entryType)} entry and signs outcome ${JSON.stringify(predicate['outcome'] ?? null)}, where ${entryType as string} signs ${outcome}.`);
    }
    const org = predicate['org_id'];
    if (org !== null && typeof org !== 'string') return fail(`The entry signs org_id ${JSON.stringify(org)}, which is not an org id or null.`);
    const subject = statement['subject'];
    const s0 = Array.isArray(subject) && isRecord(subject[0]) ? subject[0] : undefined;
    const digest = isRecord(s0?.['digest']) ? s0['digest']['sha256'] : undefined;
    const expected = sha256HexString(`${String(predicate['schema_type'])}:${String(predicate['schema_version'])}`);
    if (s0?.['name'] !== 'schema_artifact' || !(digest instanceof Uint8Array) || Buffer.from(digest).toString('hex') !== expected) {
      return fail(`The entry's signed subject is not the schema_artifact digest of ${String(predicate['schema_type'])}:${String(predicate['schema_version'])}.`);
    }
    if (chainOrg === undefined) chainOrg = { org, position };
    else if (!same(chainOrg.org, org)) {
      return fail(`The entry signs ${label(org)}, and the entry at position ${chainOrg.position} signs ${label(chainOrg.org)}: the chain holds two orgs' registrations.`);
    }
    if (!same(org, statedOrgId)) {
      return fail(`The entry signs ${label(org)}, and chainMetadata.orgId states ${label(statedOrgId)}: the unsigned metadata was edited, or the entry is another chain's.`);
    }
    const payload = raw['payload'];
    if (isRecord(payload)) {
      const extra = unexpectedPayloadKeys(entryType as string, payload);
      if (extra.length > 0) {
        return fail(`The entry's payload carries ${extra.map((k) => JSON.stringify(k)).join(', ')}, which the signed statement does not carry and the Server does not write on a ${String(entryType)} entry: the payload was edited.`);
      }
    }
  }
  return { recordId: checkpointKey };
}
