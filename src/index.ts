/**
 * @agledger/verify-core: shared offline verification core for AGLedger audit
 * chains. One dependency (cborg), no network. The SDK /verify subpath, the CLI,
 * the MCP server, and @agledger/verify all build on this single body of logic.
 */
export { suggestion } from './failures.js';
export type { FailureCode } from './failures.js';

export {
  ACCOUNTED_ENTRY_CODE,
  buildAgentKeyRegistry,
  buildKeyRegistry,
  chainOfScope,
  distrustAccounts,
  earliestKeyActivation,
  placeInKeyWindow,
  verifyChain,
  writtenWhileSigning,
} from './chain.js';
export type {
  AccountedEntry,
  AccountedEntryCode,
  AgentKeyEntry,
  AgentKeyRegistry,
  KeySource,
  KeyTrustState,
  KeyWindowPlacement,
  VerificationKey,
  KeyRegistry,
  NormalizedEntry,
  OptionalCheck,
  CheckApplicability,
  SignatureOutcome,
  ChainEntryResult,
  ChainResult,
  EvidenceBindingCounts,
  HistorySealCounts,
  SignatureCoverage,
  VerifyChainOptions,
} from './chain.js';

export { NOT_A_RECORD_EXPORT, auditVaultExportKind, capVerdict, verifyAuditExport } from './audit-export.js';
export { PERMIT_EVIDENCE_CHECKS, REDEMPTION_MAX_LEAD_SECONDS, actionDigest, isPermitExport, verifyPermitEvidence } from './permit-evidence.js';
export type {
  PermitEvidence,
  PermitEvidenceActor,
  PermitEvidenceCheck,
  PermitEvidenceCheckName,
  PermitEvidenceNotChecked,
} from './permit-evidence.js';
export type {
  VerdictCap,
  VerdictCapReason,
  AuditExportEntryInput,
  RecordAuditExportInput,
  SigningKeyWindow,
  VerifyExportOptions,
  SuppliedKeyEntry,
  EntryVerificationResult,
  VerifyExportResult,
  ExportOptionalCheck,
} from './audit-export.js';

export {
  KEY_STATEMENT_CTY,
  KEY_STATEMENT_KINDS,
  applyKeyTrust,
  assertNotPinnedAndDistrusted,
  computeKeyTrust,
  keyStatementFromDumpRow,
  keyStatementsFromExport,
  keyStatementsFromVerificationKeys,
  parseDistrustedKeys,
  parseTrustAnchors,
  reportKeyTrust,
  settleKeyTrust,
  spkiSha256,
  sealedVerdict,
  pinReachesNoKey,
  isPostQuantumKey,
  pinPredatesDetail,
  pinPredatesSuccessors,
  isUnverifiable,
  unverifiableVerdict,
  verdictOf,
  trustKeyFromDumpRow,
} from './key-statements.js';
export type {
  ComputeKeyTrustInput,
  DistrustedKey,
  DistrustSpan,
  DumpKeyStatementRow,
  DumpSigningKeyRow,
  KeyRegistryFinding,
  KeyRegistryFindingCode,
  KeyStatementInput,
  KeyStatementKind,
  KeyTrust,
  KeyTrustEntry,
  KeyTrustNote,
  KeyTrustReport,
  KeyTrustStatus,
  PublishedKeyStatement,
  TrustKeyInput,
  Verdict,
  VerificationKeysDocument,
} from './key-statements.js';
export {
  BATCH_HEAD_CTY,
  BATCH_LEAF_FORMAT,
  BATCH_MARKER_LABEL,
  BATCH_PENDING_GRACE_SECONDS,
  batchLeafBytes,
  checkBatchProof,
  isBatchedProtectedHeader,
} from './batch.js';
export type { BatchHeadRegistry, BatchHeadVerdict, BatchProofInput } from './batch.js';
export { buildBatchHeadRegistry, judgeBatchHead } from './batch-head.js';
export type { BatchHeadInput } from './batch-head.js';
export { HISTORY_SEAL_CTY, PLATFORM_OPS_CHAIN_KEY, judgeHistorySeal, planHistorySeals, resolveHistorySealLeaf } from './history-seal.js';
export type { HistorySealCover, HistorySealInput, HistorySealLeaf, HistorySealPlan, HistorySealProofInput, HistorySealVerdict } from './history-seal.js';
export {
  FEDERATION_KEY_STATEMENT_DOMAIN,
  FEDERATION_WIRE_SCHEME,
  buildFederationKeyRegistry,
  canonicalizeJson,
  checkFederationWire,
  extractFederationWire,
  federationSignInput,
  normalizeFederationKey,
  FEDERATION_KEY_WINDOW_SKEW_MS,
  FEDERATION_ACK_DOMAIN,
  FEDERATION_ACK_KINDS,
  FEDERATION_CO_SIGN_CLAIM_FIELDS,
  FEDERATION_CO_SIGN_DOMAIN,
  FederationKeyHistoryError,
  verifyFederationAck,
  verifyFederationCoSign,
} from './federation-wire.js';
export type {
  FederationKeyEntry,
  FederationKeyHistoryDocument,
  FederationKeyHistoryStatement,
  FederationKeyRegistry,
  FederationTrustedKey,
  FederationWire,
  FederationWireOutcome,
  CheckFederationWireOptions,
  FederationAckInput,
  FederationCoSignInput,
  FederationSignatureOutcome,
} from './federation-wire.js';
export { instantMs } from './instant.js';
export { assertKnownOptions } from './options.js';

export {
  sha256Hex,
  sha256HexString,
  verifyEd25519Bytes,
  verifySignatureBytes,
  resolveKeyAlgorithm,
  algorithmByName,
  runtimeCanCompute,
  looksLikeEd25519Key,
  describeUnsupportedAlgorithm,
  hostRefusalCause,
  uncomputableAlgorithm,
  uncomputableAlgorithms,
  uncomputableNote,
  verifyAsIfHostComputed,
  isVerifyingAsIfHostComputed,
  hasComputableAnchor,
  anchorAlgorithms,
  unverifiableDetail,
  NODE_FLOOR,
  runtimeBelowFloor,
  belowFloorNotice,
  decodeCoseSign1,
  verifyCoseSign1,
  extractActorClaim,
  extractChainClaim,
  extractKid,
  extractOnBehalfOfClaim,
  extractTraceparentClaim,
  extractAgentSignatureClaim,
  agentJwkThumbprint,
  agentJwkToSpki,
  agentKeyAlgorithm,
  ed25519JwkThumbprint,
  ed25519JwkToSpki,
  verifyAgentSignature,
  AGENT_SIGNATURE_CONTEXT,
  decodePredicate,
  buildPredicateForRow,
  stripEnvelopeExtensions,
  deepEqual,
  orgReadLeafHash,
  orgReadMerkleRoot,
  verifyOrgReadInclusion,
  rfc9162LeafHash,
  rfc9162NodeHash,
  verifyRfc9162Inclusion,
  extractReceiptInclusionProof,
  verifyReceipt,
} from './primitives.js';
export type {
  CoseSign1Parts,
  CoseVerifyOutcome,
  KeyAlgorithm,
  ActorClaim,
  ChainClaim,
  AgentPublicKeyJwk,
  AgentSignatureClaim,
  AgentSignatureOutcome,
  ReceiptInclusionProof,
  ReceiptVerifyOutcome,
  Uncomputable,
  UncomputableAlgorithm,
  RuntimeBelowFloor,
} from './primitives.js';

export { decodeSignedClaim, uuidSubjectDigest, UNSIGNED_KID } from './claim.js';
export type { SignedClaim } from './claim.js';
export { verifyExportCheckpoint, verifyExportReceipts } from './export-evidence.js';
export type {
  CheckpointEvidenceInput,
  CheckpointEvidenceReport,
  ExportCheckpointInput,
  ReceiptCounts,
} from './export-evidence.js';
export {
  ANCHOR_DOCUMENT_VERSION,
  KEY_WINDOW_CLOCK_SKEW_SECONDS,
  VAULT_CHECKPOINT_PREDICATE_TYPE,
  anchorDocumentChainKey,
  anchorObjectKeyOfPath,
  compareCheckpointAnchors,
  placeSignedIat,
  rewindAcknowledgementOf,
  unreadableAnchorVerdict,
  verifyRewindAcknowledgements,
} from './anchors.js';
export type {
  AcknowledgedRewindInput,
  AcknowledgementReport,
  AcknowledgementVerdict,
  AnchorChainView,
  AnchorComparison,
  AnchorDisagreementCode,
  AnchorDocumentInput,
  AnchorFinding,
  AnchorNotComparableReason,
  AnchorVerdict,
  CoveredFinding,
  RewindAcknowledgement,
} from './anchors.js';
export { verifyCheckpointCoverage, verifyExportAnchors } from './export-anchors.js';
export type { CheckpointCoverageReport, ExportAnchorsReport, ExportAnchorsWalkView, ExportEvidenceFinding } from './export-anchors.js';
export { CONTENT_BOUND_ENTRY_TYPES, CONTENT_HASH_PATTERN, readComplianceRecords, verifyAttestations } from './attestation.js';
export type { AttestationEntryReport, AttestationFinding, AttestationReport, AttestationEntryView, ComplianceRecordInput } from './attestation.js';
export { verifyBulkExport } from './bulk-export.js';
export type { BulkWalkChainSet, BulkWalkQuery, VerifyBulkExportOptions, VerifyBulkExportResult } from './bulk-export.js';
export type { AcknowledgementSource } from './acknowledgements.js';
export { walkOrder } from './export-pages.js';
export { schemaCheckpointKey, verifySchemaChainExport } from './schema-chain-export.js';
export type { VerifySchemaChainExportOptions, VerifySchemaChainExportResult } from './schema-chain-export.js';
export type {
  BulkExportPage,
  ExportChainResult,
  ExportPageMetadata,
  ExportPageRow,
  ExportReadTime,
  ReadTimeSource,
  ExportWalkFinding,
  ExportWalkInput,
  ExportWalkReport,
  ExportWalkResultBase,
  SchemaChainExportPage,
} from './export-pages.js';
export { judgeListedCheckpoints } from './walk-checkpoints.js';
export type { ChainHeldTo, ListedCheckpointFinding, ListedCheckpointOutcome, ListedCheckpointView, VaultCheckpointRow, VaultCheckpointsPage } from './walk-checkpoints.js';
export type { WalkAcknowledgements, WalkAnchorsReport } from './walk-anchors.js';
export { orgReadDocumentKind, READ_LOG_STAMP_SKEW_SECONDS, readLogStampDisagreement, verifyOrgReadCheckpoint, verifyOrgReadLog, verifyOrgReadProof } from './read-log.js';
export type {
  OrgReadCheckpointInput,
  OrgReadCheckpointReport,
  OrgReadCheckpointsPage,
  OrgReadCosignatureReport,
  OrgReadCosignerKey,
  OrgReadDumpRow,
  OrgReadEntriesPage,
  OrgReadEntryInput,
  OrgReadFinding,
  OrgReadLeafReport,
  OrgReadListedCheckpoint,
  OrgReadProofInput,
  VerifyOrgReadCheckpointResult,
  VerifyOrgReadLogResult,
  VerifyOrgReadOptions,
  VerifyOrgReadProofResult,
} from './read-log.js';
