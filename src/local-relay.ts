import { randomUUID } from "node:crypto";

import type { PseudonymousLocalDeletionCommandSchema } from "@agng/cloud-contracts";
import {
  ClaimedJobPayloadSchema,
  ControlSnapshotProjectionSchema,
  JobEventSchema,
  SafeResultProjectionSchema,
  canonicalizeJson,
  sha256Hex,
  type ClaimedJobPayload,
  type JobEvent,
  type JsonValue,
  type LocalMailboxOwnerCommand,
  type OwnerControlCommand,
  type OwnerActionResult,
  type OwnerMemberExportRetrieval,
  type ControlSnapshotProjection,
  type ProviderAuthorizationReleaseResolution,
  type ProviderExecutionAuthorization,
  type ProviderExecutionExpiredUnused,
  type ProviderExecutionAbort,
  type ProviderExecutionStart,
  type ProviderExecutionSettlement,
  type ProviderExecutionUncertainty,
  type SafeResultProjection,
} from "@agng/cloud-contracts";

type PseudonymousLocalDeletionCommand = ReturnType<
  (typeof PseudonymousLocalDeletionCommandSchema)["parse"]
>;

export interface LocalAcceptance {
  cloudJobId: string;
  localRunId: string;
  queueJobId: string;
  claimEnvelopeSha256: string;
  localMappingKeySha256: string;
  acceptanceEvidenceSha256: string;
  duplicate: boolean;
}

export interface CanonicalLocalResultInput {
  cloudJobId: string;
  resultSha256: string;
  provenanceSha256: string;
  resultBytes: number;
  safeProjection: SafeResultProjection;
  resultStorageLocator: string;
  provenanceStorageLocator: string;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  providerRequestIdSha256?: string;
  providerModel: string;
  providerInputTokens: number;
  providerOutputTokens: number;
  providerTotalTokens: number;
  providerCostMicrousd: number;
  localArtifactId?: string;
}

export interface LocalDelivery {
  deliveryId: string;
  cloudJobId: string;
  kind: "progress" | "result";
  payloadSha256: string;
  safeProjection: JsonValue;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  eventSequence?: number;
  resultSha256?: string;
  provenanceSha256?: string;
  resultBytes?: number;
  acceptanceEvidenceSha256?: string;
  deliveryEvidenceSha256?: string;
  safeProjectionSha256?: string;
}

export interface LocalHeartbeatSummary {
  queued: number;
  leased: number;
  running: number;
  deliveryPending: number;
  capacity: "available" | "busy" | "paused";
}

export interface LocalLeaseRenewal {
  cloudJobId: string;
  leaseTokenSha256: string;
  rowVersion: number;
  expiresAt: Date;
}

export interface LocalProviderAuthorizationRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  claimEnvelopeSha256: string;
  frozenProfile: ClaimedJobPayload["frozenProfile"];
  requestKind: ClaimedJobPayload["requestKind"];
  modelPolicyId: string;
  modelPolicyChecksum: string;
  maximumInputTokens: number;
  maximumOutputTokens: number;
  maximumTotalTokens: number;
  maximumMicrousd: number;
}

export interface LocalProviderSettlementRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  authorizedJobRowVersion: number;
  providerRequestSha256: string;
  modelPolicyChecksum: string;
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
  actualMicrousd: number;
  providerResultSha256: string;
}

export interface LocalProviderUncertaintyRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  authorizedJobRowVersion: number;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  providerRequestSha256: string;
  uncertaintyReason:
    | "network_or_timeout_after_start"
    | "provider_usage_missing"
    | "provider_usage_outside_authorization"
    | "provider_response_lost_after_start"
    | "local_crash_after_provider_response"
    | "canonical_persistence_failed_after_response";
  uncertaintyEvidenceSha256: string;
}

export interface LocalProviderStartRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  authorizedJobRowVersion: number;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  providerRequestSha256: string;
}

export interface LocalProviderAuthorizationReleaseRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  authorizedJobRowVersion: number;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  releaseEvidenceSha256: string;
}

export interface LocalProviderAbortRequest {
  localAuthorizationId: string;
  cloudJobId: string;
  idempotencyKey: string;
  leaseTokenSha256: string;
  expectedRowVersion: number;
  authorizedJobRowVersion: number;
  providerAuthorizationId: string;
  providerAuthorizationSha256: string;
  providerRequestSha256: string;
  abortEvidenceSha256: string;
}

export interface LocalQueueCancellation {
  cloudJobId: string;
  memberTenantId: string;
  localRunId: string;
  queueJobId: string;
}

export interface LocalQueueAcceptanceInput {
  mappingId: string;
  memberTenantId: string;
  localRunId: string;
  idempotencyKey: string;
  claim: ClaimedJobPayload;
}

export type LocalMailboxCommandResolution =
  | {
      disposition: "acknowledge";
      outcome: "applied" | "idempotent" | "rejected";
      safeReasonCode: string;
    }
  | { disposition: "retry"; safeReasonCode: string };

/** Downloads and durably verifies private claim uploads before the queue pointer is emitted. */
export interface LocalIngressBoundary {
  prepare(input: LocalQueueAcceptanceInput): Promise<void>;
}

/** This boundary must call the existing authoritative local service/BullMQ handoff. */
export interface ExistingLocalQueueBoundary {
  assertReady(): void;
  enqueue(input: LocalQueueAcceptanceInput): Promise<{ queueJobId: string }>;
  requestCancellation(input: {
    memberTenantId: string;
    localRunId: string;
    queueJobId: string;
  }): Promise<"cancelled" | "already_running" | "already_terminal">;
}

export interface StoredLocalAcceptance {
  mappingId: string;
  cloudJobId: string;
  cloudIdempotencyKey: string;
  claimEnvelopeSha256: string;
  memberTenantId: string;
  localRunId: string;
  queueJobId?: string;
  localMappingKeySha256?: string;
  acceptanceEvidenceSha256?: string;
  status:
    | "received"
    | "accepted_local"
    | "queued_local"
    | "running_local"
    | "result_pending_delivery"
    | "completed"
    | "cancelled"
    | "failed"
    | "deleting"
    | "deleted";
}

export interface LocalRelayStore {
  assertReady(): void;
  resolveAcceptance(input: {
    claim: ClaimedJobPayload;
    claimEnvelopeSha256: string;
  }): Promise<{ acceptance: StoredLocalAcceptance; duplicate: boolean }>;
  markQueued(input: {
    cloudJobId: string;
    cloudIdempotencyKey: string;
    claimEnvelopeSha256: string;
    queueJobId: string;
  }): Promise<StoredLocalAcceptance>;
  appendProgress(event: JobEvent): Promise<void>;
  pendingDeliveries(limit: number): Promise<readonly LocalDelivery[]>;
  persistAuthoritativeJobState(input: {
    cloudJobId: string;
    expectedRowVersion: number;
    authoritativeRowVersion: number;
    leaseExpiresAt?: Date;
  }): Promise<void>;
  markDelivered(input: {
    deliveryId: string;
    expectedRowVersion: number;
    authoritativeRowVersion: number;
  }): Promise<void>;
  markDeliveryRetry(input: {
    deliveryId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  heartbeatSummary(): Promise<LocalHeartbeatSummary>;
  markHeartbeat(at: Date): Promise<void>;
  pendingLeaseRenewals(limit: number, renewBefore: Date): Promise<readonly LocalLeaseRenewal[]>;
  pendingProviderAuthorizations(
    limit: number,
  ): Promise<readonly LocalProviderAuthorizationRequest[]>;
  markProviderAuthorized(input: {
    localAuthorizationId: string;
    authorization: ProviderExecutionAuthorization;
  }): Promise<void>;
  markProviderAuthorizationRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderStarts(limit: number): Promise<readonly LocalProviderStartRequest[]>;
  markProviderStartAuthorized(input: {
    localAuthorizationId: string;
    operationId: string;
    start: ProviderExecutionStart;
  }): Promise<void>;
  markProviderStartExpiredUnused(input: {
    localAuthorizationId: string;
    operationId: string;
    resolution: ProviderExecutionExpiredUnused;
  }): Promise<void>;
  markProviderStartRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderAborts(limit: number): Promise<readonly LocalProviderAbortRequest[]>;
  markProviderAborted(input: {
    localAuthorizationId: string;
    operationId: string;
    abort: ProviderExecutionAbort;
  }): Promise<void>;
  markProviderAbortRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderAuthorizationReleases(
    limit: number,
  ): Promise<readonly LocalProviderAuthorizationReleaseRequest[]>;
  markProviderAuthorizationReleased(input: {
    localAuthorizationId: string;
    operationId: string;
    release: ProviderAuthorizationReleaseResolution;
  }): Promise<void>;
  markProviderAuthorizationReleaseRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderSettlements(limit: number): Promise<readonly LocalProviderSettlementRequest[]>;
  markProviderSettled(input: {
    localAuthorizationId: string;
    settlement: ProviderExecutionSettlement;
  }): Promise<void>;
  markProviderSettlementRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderUncertainties(limit: number): Promise<readonly LocalProviderUncertaintyRequest[]>;
  markProviderUncertaintyRecorded(input: {
    localAuthorizationId: string;
    operationId: string;
    uncertainty: ProviderExecutionUncertainty;
  }): Promise<void>;
  markProviderUncertaintyRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  controlSnapshotCursor(): Promise<string | undefined>;
  storeControlSnapshot(
    snapshot: ControlSnapshotProjection,
  ): Promise<readonly LocalQueueCancellation[]>;
  recordCanonicalResult(input: CanonicalLocalResultInput): Promise<{
    deliveryId: string;
    resultId: string;
    duplicate: boolean;
  }>;
  pendingOwnerControlCommands(limit: number): Promise<readonly OwnerControlCommand[]>;
  persistOwnerMemberExport(input: {
    command: Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
    retrieval: OwnerMemberExportRetrieval;
  }): Promise<{ duplicate: boolean; localRelativePath: string }>;
  cleanupCancelledCanonicalResults(
    limit: number,
  ): Promise<{ removedFiles: number; removedRows: number }>;
  cleanupOwnerMemberExports(
    observedAt: Date,
    limit: number,
  ): Promise<{ removedFiles: number; removedRows: number; recoveredFiles: number }>;
  markOwnerControlCommand(input: {
    commandId: string;
    outcome: "applied" | "idempotent" | "rejected";
    safeCode: string;
    rowVersion?: number;
    safeResult?: OwnerActionResult;
  }): Promise<void>;
  markOwnerControlCommandRetry(input: {
    commandId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  /** Durably raises the cancellation fence before any best-effort queue signal is attempted. */
  prepareMailboxCancellation(
    command: Extract<LocalMailboxOwnerCommand, { commandKind: "cancel_local_job" }>,
  ): Promise<LocalQueueCancellation | undefined>;
  applyMailboxOwnerCommand(
    command: LocalMailboxOwnerCommand,
  ): Promise<{ outcome: "applied" | "idempotent" | "rejected"; safeReasonCode: string }>;
  applyDeletionCommand(
    command: PseudonymousLocalDeletionCommand,
  ): Promise<{ commandSha256: string; acknowledgementSha256: string }>;
}

/**
 * The relay is deliberately not a BullMQ consumer. It persists acceptance before delegating one
 * idempotent enqueue to the existing local service boundary.
 */
export interface LocalCloudRelay {
  assertReady(): void;
  acceptClaim(payload: ClaimedJobPayload): Promise<LocalAcceptance>;
  recordProgress(event: JobEvent): Promise<void>;
  pendingDeliveries(limit: number): Promise<readonly LocalDelivery[]>;
  persistAuthoritativeJobState(input: {
    cloudJobId: string;
    expectedRowVersion: number;
    authoritativeRowVersion: number;
    leaseExpiresAt?: Date;
  }): Promise<void>;
  markDelivered(input: {
    deliveryId: string;
    expectedRowVersion: number;
    authoritativeRowVersion: number;
  }): Promise<void>;
  markDeliveryRetry(input: {
    deliveryId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  heartbeatSummary(): Promise<LocalHeartbeatSummary>;
  markHeartbeat(at: Date): Promise<void>;
  pendingLeaseRenewals(limit: number, renewBefore: Date): Promise<readonly LocalLeaseRenewal[]>;
  pendingProviderAuthorizations(
    limit: number,
  ): Promise<readonly LocalProviderAuthorizationRequest[]>;
  markProviderAuthorized(input: {
    localAuthorizationId: string;
    authorization: ProviderExecutionAuthorization;
  }): Promise<void>;
  markProviderAuthorizationRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderStarts(limit: number): Promise<readonly LocalProviderStartRequest[]>;
  markProviderStartAuthorized(input: {
    localAuthorizationId: string;
    operationId: string;
    start: ProviderExecutionStart;
  }): Promise<void>;
  markProviderStartExpiredUnused(input: {
    localAuthorizationId: string;
    operationId: string;
    resolution: ProviderExecutionExpiredUnused;
  }): Promise<void>;
  markProviderStartRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderAborts(limit: number): Promise<readonly LocalProviderAbortRequest[]>;
  markProviderAborted(input: {
    localAuthorizationId: string;
    operationId: string;
    abort: ProviderExecutionAbort;
  }): Promise<void>;
  markProviderAbortRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderAuthorizationReleases(
    limit: number,
  ): Promise<readonly LocalProviderAuthorizationReleaseRequest[]>;
  markProviderAuthorizationReleased(input: {
    localAuthorizationId: string;
    operationId: string;
    release: ProviderAuthorizationReleaseResolution;
  }): Promise<void>;
  markProviderAuthorizationReleaseRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderSettlements(limit: number): Promise<readonly LocalProviderSettlementRequest[]>;
  markProviderSettled(input: {
    localAuthorizationId: string;
    settlement: ProviderExecutionSettlement;
  }): Promise<void>;
  markProviderSettlementRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  pendingProviderUncertainties(limit: number): Promise<readonly LocalProviderUncertaintyRequest[]>;
  markProviderUncertaintyRecorded(input: {
    localAuthorizationId: string;
    operationId: string;
    uncertainty: ProviderExecutionUncertainty;
  }): Promise<void>;
  markProviderUncertaintyRetry(input: {
    localAuthorizationId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  controlSnapshotCursor(): Promise<string | undefined>;
  storeControlSnapshot(snapshot: ControlSnapshotProjection): Promise<void>;
  recordCanonicalResult(input: CanonicalLocalResultInput): Promise<{
    deliveryId: string;
    resultId: string;
    duplicate: boolean;
  }>;
  pendingOwnerControlCommands(limit: number): Promise<readonly OwnerControlCommand[]>;
  persistOwnerMemberExport(input: {
    command: Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
    retrieval: OwnerMemberExportRetrieval;
  }): Promise<{ duplicate: boolean; localRelativePath: string }>;
  cleanupCancelledCanonicalResults(
    limit: number,
  ): Promise<{ removedFiles: number; removedRows: number }>;
  cleanupOwnerMemberExports(
    observedAt: Date,
    limit: number,
  ): Promise<{ removedFiles: number; removedRows: number; recoveredFiles: number }>;
  markOwnerControlCommand(input: {
    commandId: string;
    outcome: "applied" | "idempotent" | "rejected";
    safeCode: string;
    rowVersion?: number;
    safeResult?: OwnerActionResult;
  }): Promise<void>;
  markOwnerControlCommandRetry(input: {
    commandId: string;
    safeErrorCode: string;
    nextAttemptAt: Date;
  }): Promise<void>;
  applyMailboxOwnerCommand(
    command: LocalMailboxOwnerCommand,
  ): Promise<LocalMailboxCommandResolution>;
  applyDeletionCommand(
    command: PseudonymousLocalDeletionCommand,
  ): Promise<{ commandSha256: string; acknowledgementSha256: string }>;
}

export function createProductionLocalRelay(input: {
  store: LocalRelayStore;
  queue: ExistingLocalQueueBoundary;
  ingress: LocalIngressBoundary;
}): LocalCloudRelay {
  return {
    assertReady() {
      input.store.assertReady();
      input.queue.assertReady();
    },
    async acceptClaim(payloadInput) {
      const payload = ClaimedJobPayloadSchema.parse(payloadInput);
      const claimEnvelopeSha256 = immutableClaimSha256(payload);
      const resolved = await input.store.resolveAcceptance({
        claim: payload,
        claimEnvelopeSha256,
      });
      const current = resolved.acceptance;
      if (current.claimEnvelopeSha256 !== claimEnvelopeSha256) {
        throw new LocalRelayConflictError("cloud_claim_hash_conflict");
      }
      if (["cancelled", "failed", "deleting", "deleted"].includes(current.status)) {
        throw new LocalRelayConflictError("cloud_claim_not_eligible");
      }
      if (current.queueJobId) {
        if (!current.localMappingKeySha256 || !current.acceptanceEvidenceSha256) {
          throw new LocalRelayConflictError("local_acceptance_evidence_missing");
        }
        return {
          cloudJobId: current.cloudJobId,
          localRunId: current.localRunId,
          queueJobId: current.queueJobId,
          claimEnvelopeSha256,
          localMappingKeySha256: current.localMappingKeySha256,
          acceptanceEvidenceSha256: current.acceptanceEvidenceSha256,
          duplicate: true,
        };
      }

      const queueInput = {
        mappingId: current.mappingId,
        memberTenantId: current.memberTenantId,
        localRunId: current.localRunId,
        idempotencyKey: `cloud:${payload.internalMemberId}:${payload.idempotencyKey}`,
        claim: payload,
      };
      await input.ingress.prepare(queueInput);
      const queued = await input.queue.enqueue(queueInput);
      if (!queued.queueJobId.trim()) {
        throw new Error("The local queue boundary returned no job identity.");
      }
      const accepted = await input.store.markQueued({
        cloudJobId: payload.jobId,
        cloudIdempotencyKey: payload.idempotencyKey,
        claimEnvelopeSha256,
        queueJobId: queued.queueJobId,
      });
      return {
        cloudJobId: accepted.cloudJobId,
        localRunId: accepted.localRunId,
        queueJobId: queued.queueJobId,
        claimEnvelopeSha256,
        localMappingKeySha256: requiredHash(
          accepted.localMappingKeySha256,
          "local_mapping_key_missing",
        ),
        acceptanceEvidenceSha256: requiredHash(
          accepted.acceptanceEvidenceSha256,
          "local_acceptance_evidence_missing",
        ),
        duplicate: resolved.duplicate,
      };
    },
    async recordProgress(event) {
      await input.store.appendProgress(JobEventSchema.parse(event));
    },
    pendingDeliveries(limit) {
      return input.store.pendingDeliveries(boundBatchSize(limit));
    },
    persistAuthoritativeJobState(state) {
      return input.store.persistAuthoritativeJobState(state);
    },
    markDelivered(delivery) {
      return input.store.markDelivered(delivery);
    },
    markDeliveryRetry(retry) {
      return input.store.markDeliveryRetry(retry);
    },
    heartbeatSummary() {
      return input.store.heartbeatSummary();
    },
    markHeartbeat(at) {
      return input.store.markHeartbeat(at);
    },
    pendingLeaseRenewals(limit, renewBefore) {
      return input.store.pendingLeaseRenewals(boundBatchSize(limit), renewBefore);
    },
    pendingProviderAuthorizations(limit) {
      return input.store.pendingProviderAuthorizations(boundBatchSize(limit));
    },
    markProviderAuthorized(result) {
      return input.store.markProviderAuthorized(result);
    },
    markProviderAuthorizationRetry(result) {
      return input.store.markProviderAuthorizationRetry(result);
    },
    pendingProviderStarts(limit) {
      return input.store.pendingProviderStarts(boundBatchSize(limit));
    },
    markProviderStartAuthorized(result) {
      return input.store.markProviderStartAuthorized(result);
    },
    markProviderStartExpiredUnused(result) {
      return input.store.markProviderStartExpiredUnused(result);
    },
    markProviderStartRetry(result) {
      return input.store.markProviderStartRetry(result);
    },
    pendingProviderAborts(limit) {
      return input.store.pendingProviderAborts(boundBatchSize(limit));
    },
    markProviderAborted(result) {
      return input.store.markProviderAborted(result);
    },
    markProviderAbortRetry(result) {
      return input.store.markProviderAbortRetry(result);
    },
    pendingProviderAuthorizationReleases(limit) {
      return input.store.pendingProviderAuthorizationReleases(boundBatchSize(limit));
    },
    markProviderAuthorizationReleased(result) {
      return input.store.markProviderAuthorizationReleased(result);
    },
    markProviderAuthorizationReleaseRetry(result) {
      return input.store.markProviderAuthorizationReleaseRetry(result);
    },
    pendingProviderSettlements(limit) {
      return input.store.pendingProviderSettlements(boundBatchSize(limit));
    },
    markProviderSettled(result) {
      return input.store.markProviderSettled(result);
    },
    markProviderSettlementRetry(result) {
      return input.store.markProviderSettlementRetry(result);
    },
    pendingProviderUncertainties(limit) {
      return input.store.pendingProviderUncertainties(boundBatchSize(limit));
    },
    markProviderUncertaintyRecorded(result) {
      return input.store.markProviderUncertaintyRecorded(result);
    },
    markProviderUncertaintyRetry(result) {
      return input.store.markProviderUncertaintyRetry(result);
    },
    controlSnapshotCursor() {
      return input.store.controlSnapshotCursor();
    },
    async storeControlSnapshot(snapshot) {
      const cancellations = await input.store.storeControlSnapshot(snapshot);
      for (const cancellation of cancellations) {
        await input.queue.requestCancellation(cancellation);
      }
    },
    recordCanonicalResult(result) {
      return input.store.recordCanonicalResult(result);
    },
    pendingOwnerControlCommands(limit) {
      return input.store.pendingOwnerControlCommands(boundBatchSize(limit));
    },
    persistOwnerMemberExport(exportInput) {
      return input.store.persistOwnerMemberExport(exportInput);
    },
    cleanupCancelledCanonicalResults(limit) {
      return input.store.cleanupCancelledCanonicalResults(boundBatchSize(limit));
    },
    cleanupOwnerMemberExports(observedAt, limit) {
      return input.store.cleanupOwnerMemberExports(observedAt, boundBatchSize(limit));
    },
    markOwnerControlCommand(result) {
      return input.store.markOwnerControlCommand(result);
    },
    markOwnerControlCommandRetry(result) {
      return input.store.markOwnerControlCommandRetry(result);
    },
    async applyMailboxOwnerCommand(command) {
      if (command.commandKind === "cancel_local_job") {
        const cancellation = await input.store.prepareMailboxCancellation(command);
        if (cancellation) {
          const queueState = await input.queue.requestCancellation(cancellation);
          if (queueState === "already_running") {
            return {
              disposition: "retry",
              safeReasonCode: "local_cancellation_waiting_for_terminal",
            };
          }
        }
      }
      return {
        disposition: "acknowledge",
        ...(await input.store.applyMailboxOwnerCommand(command)),
      };
    },
    applyDeletionCommand(command) {
      return input.store.applyDeletionCommand(command);
    },
  };
}

/** Conspicuous in-memory adapter that cannot be selected outside automated tests. */
export function createInMemoryCloudRelayForTests(): LocalCloudRelay & {
  acceptedCount(): number;
} {
  if (process.env.NODE_ENV !== "test") {
    throw new Error("The in-memory cloud relay is available only when NODE_ENV=test.");
  }
  const acceptances = new Map<string, LocalAcceptance>();
  const claims = new Map<string, ClaimedJobPayload>();
  const resultIdentities = new Map<string, string>();
  const progress: JobEvent[] = [];
  const deliveries = new Map<string, LocalDelivery>();
  let snapshotCursor: string | undefined;

  return {
    assertReady() {},
    async acceptClaim(payloadInput) {
      const payload = ClaimedJobPayloadSchema.parse(payloadInput);
      const claimEnvelopeSha256 = immutableClaimSha256(payload);
      const existing = acceptances.get(payload.jobId);
      if (existing) {
        if (existing.claimEnvelopeSha256 !== claimEnvelopeSha256) {
          throw new LocalRelayConflictError("cloud_claim_hash_conflict");
        }
        return { ...existing, duplicate: true };
      }
      const localRunId = randomUUID();
      const acceptance = {
        cloudJobId: payload.jobId,
        localRunId,
        queueJobId: `test-queue-${localRunId}`,
        claimEnvelopeSha256,
        localMappingKeySha256: sha256Hex(`test-mapping:${payload.jobId}`),
        acceptanceEvidenceSha256: sha256Hex(`test-acceptance:${payload.jobId}`),
        duplicate: false,
      };
      acceptances.set(payload.jobId, acceptance);
      claims.set(payload.jobId, payload);
      return acceptance;
    },
    async recordProgress(event) {
      progress.push(JobEventSchema.parse(event));
    },
    async pendingDeliveries(limit) {
      return [...deliveries.values()].slice(0, boundBatchSize(limit));
    },
    async persistAuthoritativeJobState() {},
    async markDelivered(delivery) {
      deliveries.delete(delivery.deliveryId);
    },
    async markDeliveryRetry() {},
    async heartbeatSummary() {
      return {
        queued: 0,
        leased: 0,
        running: 0,
        deliveryPending: deliveries.size,
        capacity: "available",
      };
    },
    async markHeartbeat() {},
    async pendingLeaseRenewals() {
      return [];
    },
    async pendingProviderAuthorizations() {
      return [];
    },
    async markProviderAuthorized() {},
    async markProviderAuthorizationRetry() {},
    async pendingProviderStarts() {
      return [];
    },
    async markProviderStartAuthorized() {},
    async markProviderStartExpiredUnused() {},
    async markProviderStartRetry() {},
    async pendingProviderAborts() {
      return [];
    },
    async markProviderAborted() {},
    async markProviderAbortRetry() {},
    async pendingProviderAuthorizationReleases() {
      return [];
    },
    async markProviderAuthorizationReleased() {},
    async markProviderAuthorizationReleaseRetry() {},
    async pendingProviderSettlements() {
      return [];
    },
    async markProviderSettled() {},
    async markProviderSettlementRetry() {},
    async pendingProviderUncertainties() {
      return [];
    },
    async markProviderUncertaintyRecorded() {},
    async markProviderUncertaintyRetry() {},
    async controlSnapshotCursor() {
      return snapshotCursor;
    },
    async storeControlSnapshot(snapshot) {
      snapshotCursor = ControlSnapshotProjectionSchema.parse(snapshot).nextCursor;
    },
    async recordCanonicalResult(result) {
      const parsed = SafeResultProjectionSchema.parse(result.safeProjection);
      const acceptance = acceptances.get(result.cloudJobId);
      const claim = claims.get(result.cloudJobId);
      if (!acceptance || !claim) throw new LocalRelayConflictError("cloud_acceptance_missing");
      const identity = sha256Hex(
        canonicalizeJson({
          resultSha256: result.resultSha256,
          provenanceSha256: result.provenanceSha256,
          resultBytes: result.resultBytes,
          resultStorageLocator: result.resultStorageLocator,
          provenanceStorageLocator: result.provenanceStorageLocator,
          providerAuthorizationId: result.providerAuthorizationId,
          providerAuthorizationSha256: result.providerAuthorizationSha256,
          providerRequestIdSha256: result.providerRequestIdSha256 ?? null,
          providerModel: result.providerModel,
          providerInputTokens: result.providerInputTokens,
          providerOutputTokens: result.providerOutputTokens,
          providerTotalTokens: result.providerTotalTokens,
          providerCostMicrousd: result.providerCostMicrousd,
          safeProjection: parsed,
        } as JsonValue),
      );
      const prior = resultIdentities.get(result.cloudJobId);
      if (prior && prior !== identity) {
        throw new LocalRelayConflictError("canonical_result_idempotency_conflict");
      }
      if (!prior) {
        resultIdentities.set(result.cloudJobId, identity);
        deliveries.set(parsed.deliveryId, {
          deliveryId: parsed.deliveryId,
          cloudJobId: result.cloudJobId,
          kind: "result",
          payloadSha256: sha256Hex(canonicalizeJson(parsed as JsonValue)),
          safeProjection: parsed as JsonValue,
          leaseTokenSha256: sha256Hex(claim.lease.leaseToken),
          expectedRowVersion: claim.lease.rowVersion,
          resultSha256: result.resultSha256,
          provenanceSha256: result.provenanceSha256,
          resultBytes: result.resultBytes,
          acceptanceEvidenceSha256: acceptance.acceptanceEvidenceSha256,
          deliveryEvidenceSha256: sha256Hex(`test-delivery:${identity}`),
          safeProjectionSha256: sha256Hex(canonicalizeJson(parsed as JsonValue)),
        });
      }
      return {
        deliveryId: parsed.deliveryId,
        resultId: parsed.deliveryId,
        duplicate: Boolean(prior),
      };
    },
    async pendingOwnerControlCommands() {
      return [];
    },
    async persistOwnerMemberExport() {
      return { duplicate: false, localRelativePath: "owner-exports/mock.json" };
    },
    async cleanupCancelledCanonicalResults() {
      return { removedFiles: 0, removedRows: 0 };
    },
    async cleanupOwnerMemberExports() {
      return { removedFiles: 0, removedRows: 0, recoveredFiles: 0 };
    },
    async markOwnerControlCommand() {},
    async markOwnerControlCommandRetry() {},
    async applyMailboxOwnerCommand() {
      return {
        disposition: "acknowledge",
        outcome: "idempotent",
        safeReasonCode: "test_command_reconciled",
      };
    },
    async applyDeletionCommand(command) {
      const commandSha256 = sha256Hex(canonicalizeJson(command));
      return {
        commandSha256,
        acknowledgementSha256: sha256Hex(`test-ack:${commandSha256}`),
      };
    },
    acceptedCount() {
      return acceptances.size;
    },
  };
}

/** Fail-closed placeholder until the local import/queue adapter is explicitly composed. */
export function createUnconfiguredProductionRelay(): LocalCloudRelay {
  const unavailable = (): never => {
    throw new Error(
      "The production local relay is not configured; no cloud job was accepted or enqueued.",
    );
  };
  return {
    assertReady: unavailable,
    async acceptClaim() {
      return unavailable();
    },
    async recordProgress() {
      return unavailable();
    },
    async pendingDeliveries() {
      return unavailable();
    },
    async persistAuthoritativeJobState() {
      return unavailable();
    },
    async markDelivered() {
      return unavailable();
    },
    async markDeliveryRetry() {
      return unavailable();
    },
    async heartbeatSummary() {
      return unavailable();
    },
    async markHeartbeat() {
      return unavailable();
    },
    async pendingLeaseRenewals() {
      return unavailable();
    },
    async pendingProviderAuthorizations() {
      return unavailable();
    },
    async markProviderAuthorized() {
      return unavailable();
    },
    async markProviderAuthorizationRetry() {
      return unavailable();
    },
    async pendingProviderStarts() {
      return unavailable();
    },
    async markProviderStartAuthorized() {
      return unavailable();
    },
    async markProviderStartExpiredUnused() {
      return unavailable();
    },
    async markProviderStartRetry() {
      return unavailable();
    },
    async pendingProviderAborts() {
      return unavailable();
    },
    async markProviderAborted() {
      return unavailable();
    },
    async markProviderAbortRetry() {
      return unavailable();
    },
    async pendingProviderAuthorizationReleases() {
      return unavailable();
    },
    async markProviderAuthorizationReleased() {
      return unavailable();
    },
    async markProviderAuthorizationReleaseRetry() {
      return unavailable();
    },
    async pendingProviderSettlements() {
      return unavailable();
    },
    async markProviderSettled() {
      return unavailable();
    },
    async markProviderSettlementRetry() {
      return unavailable();
    },
    async pendingProviderUncertainties() {
      return unavailable();
    },
    async markProviderUncertaintyRecorded() {
      return unavailable();
    },
    async markProviderUncertaintyRetry() {
      return unavailable();
    },
    async controlSnapshotCursor() {
      return unavailable();
    },
    async storeControlSnapshot() {
      return unavailable();
    },
    async recordCanonicalResult() {
      return unavailable();
    },
    async pendingOwnerControlCommands() {
      return unavailable();
    },
    async persistOwnerMemberExport() {
      return unavailable();
    },
    async cleanupCancelledCanonicalResults() {
      return unavailable();
    },
    async cleanupOwnerMemberExports() {
      return unavailable();
    },
    async markOwnerControlCommand() {
      return unavailable();
    },
    async markOwnerControlCommandRetry() {
      return unavailable();
    },
    async applyMailboxOwnerCommand() {
      return unavailable();
    },
    async applyDeletionCommand() {
      return unavailable();
    },
  };
}

export class LocalRelayConflictError extends Error {
  constructor(readonly safeCode: string) {
    super(`The cloud claim could not be accepted (${safeCode}).`);
    this.name = "LocalRelayConflictError";
  }
}

/** Lease credentials rotate independently and are deliberately excluded from acceptance identity. */
export function immutableClaimSha256(payloadInput: ClaimedJobPayload): string {
  const payload = ClaimedJobPayloadSchema.parse(payloadInput);
  const { lease, ...immutable } = payload;
  void lease;
  return sha256Hex(canonicalizeJson(immutable as JsonValue));
}

function boundBatchSize(value: number): number {
  if (!Number.isSafeInteger(value)) throw new TypeError("Relay batch size must be an integer.");
  return Math.max(1, Math.min(value, 50));
}

function requiredHash(value: string | undefined, safeCode: string): string {
  if (!value || !/^[a-f0-9]{64}$/u.test(value)) throw new LocalRelayConflictError(safeCode);
  return value;
}
