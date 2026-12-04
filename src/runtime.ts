import { randomUUID } from "node:crypto";

import {
  ClaimMailboxResponseSchema,
  CLOUD_PROTOCOL_VERSION,
  ControlSnapshotProjectionSchema,
  DeviceHeartbeatResultSchema,
  DeviceMutationResultSchema,
  JobAdvanceResultSchema,
  JobDeliveryResultSchema,
  JobEventSchema,
  LeaseRenewalResultSchema,
  LocalMailboxOwnerCommandSchema,
  OwnerActionResultSchema,
  OwnerMemberExportRetrievalSchema,
  PseudonymousLocalDeletionCommandSchema,
  ProviderAuthorizationReleaseResolutionSchema,
  ProviderExecutionAuthorizationSchema,
  ProviderExecutionAbortSchema,
  ProviderExecutionStartResolutionSchema,
  ProviderExecutionSettlementSchema,
  ProviderExecutionUncertaintySchema,
  SafeResultProjectionSchema,
  canonicalizeJson,
  sha256Hex,
  type ClaimedJobPayload,
  type JsonValue,
  type OwnerActionResult,
} from "@agng/cloud-contracts";

import type { CloudBridgeConfig } from "./config.js";
import type { LocalCloudRelay, LocalDelivery } from "./local-relay.js";
import { createPollBackoff } from "./polling.js";
import { BridgeRequestError, type SignedBridgeClient } from "./signed-client.js";

const OWNER_ACTION_COMMANDS = new Set([
  "inspect_bounded_audit",
  "export_member_data",
  "reconcile_cleanup",
  "initiate_account_deletion",
]);

export interface BridgeRuntimeLogger {
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
  error(fields: Record<string, unknown>, message: string): void;
}

export async function runBridgeCycle(input: {
  client: SignedBridgeClient;
  relay: LocalCloudRelay;
  config: CloudBridgeConfig & { deviceId: string };
  buildIdentity: string;
  now?: () => Date;
}): Promise<{ hadWork: boolean }> {
  const now = input.now ?? (() => new Date());
  input.relay.assertReady();
  const canonicalCleanup = await input.relay.cleanupCancelledCanonicalResults(
    input.config.batchSize,
  );
  const cleanup = await input.relay.cleanupOwnerMemberExports(now(), input.config.batchSize);
  let hadWork =
    canonicalCleanup.removedFiles +
      canonicalCleanup.removedRows +
      cleanup.removedFiles +
      cleanup.removedRows +
      cleanup.recoveredFiles >
    0;
  const heartbeat = await input.relay.heartbeatSummary();
  const heartbeatAt = now().toISOString();
  DeviceHeartbeatResultSchema.parse(
    await input.client.request<JsonValue>({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "heartbeat",
      deviceId: input.config.deviceId,
      operationId: randomUUID(),
      idempotencyKey: boundedKey(`heartbeat-${input.config.deviceId}-${heartbeatAt}`),
      buildIdentity: input.buildIdentity,
      availability: heartbeat.capacity === "paused" ? "paused" : "online",
      capacity: heartbeat.capacity,
      queueSummary: {
        queued: heartbeat.queued,
        leased: heartbeat.leased,
        running: heartbeat.running,
        deliveryPending: heartbeat.deliveryPending,
      },
      heartbeatAt,
    }),
  );
  await input.relay.markHeartbeat(new Date(heartbeatAt));

  try {
    const cursor = await input.relay.controlSnapshotCursor();
    const snapshot = ControlSnapshotProjectionSchema.parse(
      await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "fetch_control_snapshot",
        deviceId: input.config.deviceId,
        operationId: stableOperationId(`snapshot:${input.config.deviceId}:${cursor ?? "initial"}`),
        idempotencyKey: boundedKey(`control-snapshot-${cursor ?? "initial"}`),
        ...(cursor === undefined ? {} : { cursor }),
        limit: input.config.batchSize,
      }),
    );
    await input.relay.storeControlSnapshot(snapshot);
  } catch (error) {
    input.relay.assertReady();
    if (error instanceof BridgeRequestError && error.status === 409) throw error;
  }

  const renewBefore = new Date(
    now().getTime() + Math.ceil((input.config.leaseSeconds * 1_000) / 3),
  );
  const renewableLeases = await input.relay.pendingLeaseRenewals(
    input.config.batchSize,
    renewBefore,
  );
  for (const lease of renewableLeases) {
    const renewed = LeaseRenewalResultSchema.parse(
      await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "renew_lease",
        deviceId: input.config.deviceId,
        operationId: stableOperationId(
          `renew:${input.config.deviceId}:${lease.cloudJobId}:${lease.rowVersion}`,
        ),
        idempotencyKey: boundedKey(`renew-${lease.cloudJobId}-${lease.rowVersion}`),
        jobId: lease.cloudJobId,
        leaseTokenSha256: lease.leaseTokenSha256,
        expectedRowVersion: lease.rowVersion,
        leaseSeconds: input.config.leaseSeconds,
      }),
    );
    if (
      renewed.deviceId !== input.config.deviceId ||
      renewed.jobId !== lease.cloudJobId ||
      renewed.leaseTokenSha256 !== lease.leaseTokenSha256
    ) {
      throw new BridgeRequestError(409, "lease_renewal_result_mismatch");
    }
    await input.relay.persistAuthoritativeJobState({
      cloudJobId: lease.cloudJobId,
      expectedRowVersion: lease.rowVersion,
      authoritativeRowVersion: renewed.rowVersion,
      leaseExpiresAt: new Date(renewed.expiresAt),
    });
    hadWork = true;
  }

  const providerAuthorizations = await input.relay.pendingProviderAuthorizations(
    input.config.batchSize,
  );
  for (const request of providerAuthorizations) {
    try {
      const authorization = ProviderExecutionAuthorizationSchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "authorize_provider_execution",
          deviceId: input.config.deviceId,
          operationId: request.localAuthorizationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          claimEnvelopeSha256: request.claimEnvelopeSha256,
          frozenProfile: request.frozenProfile,
          requestKind: request.requestKind,
          modelPolicyId: request.modelPolicyId,
          modelPolicyChecksum: request.modelPolicyChecksum,
          maximumInputTokens: request.maximumInputTokens,
          maximumOutputTokens: request.maximumOutputTokens,
          maximumTotalTokens: request.maximumTotalTokens,
          maximumMicrousd: request.maximumMicrousd,
          authorizationLifetimeSeconds: 120,
        }),
      );
      await input.relay.markProviderAuthorized({
        localAuthorizationId: request.localAuthorizationId,
        authorization,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderAuthorizationRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_authorization_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const providerStarts = await input.relay.pendingProviderStarts(input.config.batchSize);
  for (const request of providerStarts) {
    const operationId = stableOperationId(`provider-start:${request.localAuthorizationId}`);
    try {
      const resolution = ProviderExecutionStartResolutionSchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "begin_provider_execution",
          deviceId: input.config.deviceId,
          operationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
        }),
      );
      if (resolution.startVersion === "agng-provider-execution-start-v1") {
        await input.relay.markProviderStartAuthorized({
          localAuthorizationId: request.localAuthorizationId,
          operationId,
          start: resolution,
        });
      } else {
        await input.relay.markProviderStartExpiredUnused({
          localAuthorizationId: request.localAuthorizationId,
          operationId,
          resolution,
        });
      }
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderStartRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_start_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const providerAborts = await input.relay.pendingProviderAborts(input.config.batchSize);
  for (const request of providerAborts) {
    const operationId = stableOperationId(`provider-abort:${request.localAuthorizationId}`);
    try {
      const abort = ProviderExecutionAbortSchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "abort_provider_execution_before_call",
          deviceId: input.config.deviceId,
          operationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
          abortReason: "aborted_before_provider_call",
          abortEvidenceSha256: request.abortEvidenceSha256,
        }),
      );
      await input.relay.markProviderAborted({
        localAuthorizationId: request.localAuthorizationId,
        operationId,
        abort,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderAbortRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_abort_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const providerReleases = await input.relay.pendingProviderAuthorizationReleases(
    input.config.batchSize,
  );
  for (const request of providerReleases) {
    const operationId = stableOperationId(`provider-release:${request.localAuthorizationId}`);
    try {
      const release = ProviderAuthorizationReleaseResolutionSchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "release_provider_authorization",
          deviceId: input.config.deviceId,
          operationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          releaseReason: "expired_unused",
          releaseEvidenceSha256: request.releaseEvidenceSha256,
        }),
      );
      await input.relay.markProviderAuthorizationReleased({
        localAuthorizationId: request.localAuthorizationId,
        operationId,
        release,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderAuthorizationReleaseRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_release_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const providerUncertainties = await input.relay.pendingProviderUncertainties(
    input.config.batchSize,
  );
  for (const request of providerUncertainties) {
    const operationId = stableOperationId(`provider-uncertainty:${request.localAuthorizationId}`);
    try {
      const uncertainty = ProviderExecutionUncertaintySchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "report_provider_execution_uncertain",
          deviceId: input.config.deviceId,
          operationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
          uncertaintyReason: request.uncertaintyReason,
          uncertaintyEvidenceSha256: request.uncertaintyEvidenceSha256,
        }),
      );
      await input.relay.markProviderUncertaintyRecorded({
        localAuthorizationId: request.localAuthorizationId,
        operationId,
        uncertainty,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderUncertaintyRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_uncertainty_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const providerSettlements = await input.relay.pendingProviderSettlements(input.config.batchSize);
  for (const request of providerSettlements) {
    try {
      const settlement = ProviderExecutionSettlementSchema.parse(
        await input.client.request<JsonValue>({
          protocolVersion: CLOUD_PROTOCOL_VERSION,
          operation: "settle_provider_execution",
          deviceId: input.config.deviceId,
          operationId: request.providerAuthorizationId,
          idempotencyKey: request.idempotencyKey,
          jobId: request.cloudJobId,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.expectedRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
          modelPolicyChecksum: request.modelPolicyChecksum,
          inputTokens: request.inputTokens,
          outputTokens: request.outputTokens,
          totalTokens: request.totalTokens,
          actualMicrousd: request.actualMicrousd,
          providerResultSha256: request.providerResultSha256,
        }),
      );
      await input.relay.markProviderSettled({
        localAuthorizationId: request.localAuthorizationId,
        settlement,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markProviderSettlementRetry({
        localAuthorizationId: request.localAuthorizationId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "provider_settlement_failed",
        nextAttemptAt: nextRetryAt(now(), request.localAuthorizationId),
      });
    }
  }

  const ownerCommands = await input.relay.pendingOwnerControlCommands(input.config.batchSize);
  for (const command of ownerCommands) {
    try {
      const response = await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "execute_owner_command",
        deviceId: input.config.deviceId,
        operationId: command.commandId,
        idempotencyKey: command.idempotencyKey,
        command,
      });
      if (command.commandKind === "export_member_data") {
        const retrieval = OwnerMemberExportRetrievalSchema.parse(response);
        await input.relay.persistOwnerMemberExport({ command, retrieval });
        await input.relay.markOwnerControlCommand({
          commandId: command.commandId,
          outcome: "applied",
          safeCode: "owner_export_retrieved",
          rowVersion: retrieval.rowVersion,
        });
      } else if (OWNER_ACTION_COMMANDS.has(command.commandKind)) {
        const result = OwnerActionResultSchema.parse(response);
        assertOwnerActionResultIntegrity(command.commandId, command.commandKind, result);
        await input.relay.markOwnerControlCommand({
          commandId: command.commandId,
          outcome:
            result.actionKind === "reconcile_cleanup" && result.outcome === "idempotent"
              ? "idempotent"
              : result.actionKind === "reconcile_cleanup" && result.outcome === "failed_terminal"
                ? "rejected"
                : "applied",
          safeCode:
            result.actionKind === "reconcile_cleanup" ? result.safeCode : "owner_action_completed",
          ...(result.actionKind === "inspect_bounded_audit"
            ? { rowVersion: result.targetRowVersion }
            : result.actionKind === "reconcile_cleanup"
              ? { rowVersion: result.rowVersion }
              : result.actionKind === "initiate_account_deletion"
                ? { rowVersion: result.memberRowVersion }
                : {}),
          safeResult: result,
        });
      } else {
        const result = DeviceMutationResultSchema.parse(response);
        await input.relay.markOwnerControlCommand({
          commandId: command.commandId,
          outcome: result.outcome,
          safeCode: result.safeCode,
          ...(result.rowVersion === undefined ? {} : { rowVersion: result.rowVersion }),
        });
      }
      hadWork = true;
    } catch (error) {
      await input.relay.markOwnerControlCommandRetry({
        commandId: command.commandId,
        safeErrorCode:
          error instanceof BridgeRequestError ? error.safeCode : "owner_command_failed",
        nextAttemptAt: nextRetryAt(now(), command.commandId),
      });
    }
  }

  const deliveries = await input.relay.pendingDeliveries(input.config.batchSize);
  for (const delivery of deliveries) {
    try {
      const result = await deliverOne(input, delivery);
      await input.relay.markDelivered({
        deliveryId: delivery.deliveryId,
        expectedRowVersion: delivery.expectedRowVersion,
        authoritativeRowVersion: result.rowVersion,
      });
      hadWork = true;
    } catch (error) {
      await input.relay.markDeliveryRetry({
        deliveryId: delivery.deliveryId,
        safeErrorCode: error instanceof BridgeRequestError ? error.safeCode : "delivery_failed",
        nextAttemptAt: nextRetryAt(now(), delivery.deliveryId),
      });
    }
  }

  const claimResponse = ClaimMailboxResponseSchema.parse(
    await input.client.request<JsonValue>({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "claim_job",
      deviceId: input.config.deviceId,
      operationId: randomUUID(),
      idempotencyKey: boundedKey(`claim-${randomUUID()}`),
      leaseSeconds: input.config.leaseSeconds,
    }),
  );
  assertServerTimePlausible(claimResponse.serverTime, now());

  for (const commandInput of claimResponse.ownerCommands) {
    const command = LocalMailboxOwnerCommandSchema.parse(commandInput);
    const applied = await input.relay.applyMailboxOwnerCommand(command);
    if (applied.disposition === "retry") {
      // Do not acknowledge a cancellation while the authoritative worker is still active. The
      // durable local fence remains raised and the exact cloud command will be leased again.
      hadWork = true;
      continue;
    }
    DeviceMutationResultSchema.parse(
      await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "acknowledge_owner_command",
        deviceId: input.config.deviceId,
        operationId: command.commandId,
        idempotencyKey: boundedKey(`owner-ack-${command.commandId}`),
        commandId: command.commandId,
        commandSha256: command.commandSha256,
        outcome: applied.outcome,
        safeReasonCode: applied.safeReasonCode,
      }),
    );
    hadWork = true;
  }

  for (const deletionInput of claimResponse.deletionCommands) {
    const command = PseudonymousLocalDeletionCommandSchema.parse(deletionInput);
    if (Date.parse(command.expiresAt) <= now().getTime()) {
      throw new BridgeRequestError(409, "deletion_command_expired");
    }
    const applied = await input.relay.applyDeletionCommand(command);
    DeviceMutationResultSchema.parse(
      await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "acknowledge_deletion",
        deviceId: input.config.deviceId,
        operationId: command.deletionId,
        idempotencyKey: command.idempotencyKey,
        deletionId: command.deletionId,
        commandSha256: applied.commandSha256,
        acknowledgementSha256: applied.acknowledgementSha256,
      }),
    );
    hadWork = true;
  }

  const claimed = claimResponse.claimedJob;
  if (!claimed) return { hadWork };
  assertClaimLease(claimed, input.config.deviceId, now());
  const accepted = await input.relay.acceptClaim(claimed);
  const lease = await renewLeaseIfNeeded(input, claimed, now());
  const acceptanceResult = JobAdvanceResultSchema.parse(
    await input.client.request<JsonValue>({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "acknowledge_local_acceptance",
      deviceId: input.config.deviceId,
      operationId: stableOperationId(`accept:${input.config.deviceId}:${claimed.jobId}`),
      idempotencyKey: boundedKey(`accept-${claimed.jobId}`),
      jobId: claimed.jobId,
      leaseTokenSha256: lease.leaseTokenSha256,
      expectedRowVersion: lease.rowVersion,
      // The first local acceptance may have succeeded before its HTTP response was lost. Keep the
      // exact request body stable on retry; local duplicate status is evidence, not a new mutation.
      acceptance: "accepted_local",
      acceptanceEvidenceSha256: accepted.acceptanceEvidenceSha256,
      localMappingKeySha256: accepted.localMappingKeySha256,
    }),
  );
  if (
    acceptanceResult.operation !== "acknowledge_local_acceptance" ||
    acceptanceResult.jobId !== claimed.jobId ||
    acceptanceResult.state !== "accepted_local"
  ) {
    throw new BridgeRequestError(409, "acceptance_result_mismatch");
  }
  await input.relay.persistAuthoritativeJobState({
    cloudJobId: claimed.jobId,
    expectedRowVersion: lease.rowVersion,
    authoritativeRowVersion: acceptanceResult.rowVersion,
  });
  return { hadWork: true };
}

async function deliverOne(
  input: {
    client: SignedBridgeClient;
    config: CloudBridgeConfig & { deviceId: string };
  },
  delivery: LocalDelivery,
) {
  const operationId = delivery.deliveryId;
  if (delivery.kind === "progress") {
    const event = JobEventSchema.parse(delivery.safeProjection);
    if (
      ![
        "importing_local",
        "accepted_local",
        "running_local",
        "result_pending_delivery",
        "failed_terminal",
      ].includes(event.state)
    ) {
      throw new BridgeRequestError(409, "progress_state_not_deliverable");
    }
    const result = JobAdvanceResultSchema.parse(
      await input.client.request<JsonValue>({
        protocolVersion: CLOUD_PROTOCOL_VERSION,
        operation: "append_progress",
        deviceId: input.config.deviceId,
        operationId,
        idempotencyKey: boundedKey(`progress-${delivery.deliveryId}`),
        jobId: delivery.cloudJobId,
        leaseTokenSha256: delivery.leaseTokenSha256,
        expectedRowVersion: delivery.expectedRowVersion,
        eventSequence: event.sequence,
        state: event.state as
          | "importing_local"
          | "accepted_local"
          | "running_local"
          | "result_pending_delivery"
          | "failed_terminal",
        safeCode: event.safeCode,
        ...(event.progressPercent === undefined ? {} : { progressPercent: event.progressPercent }),
        occurredAt: event.occurredAt,
      }),
    );
    if (
      result.operation !== "append_progress" ||
      result.jobId !== delivery.cloudJobId ||
      result.state !== event.state
    ) {
      throw new BridgeRequestError(409, "progress_result_mismatch");
    }
    return result;
  }

  const projection = SafeResultProjectionSchema.parse(delivery.safeProjection);
  const projectionSha256 = sha256Hex(canonicalizeJson(projection as JsonValue));
  const canonicalResultBytes = new TextEncoder().encode(projection.renderedText);
  if (
    !delivery.resultSha256 ||
    !delivery.resultBytes ||
    !delivery.acceptanceEvidenceSha256 ||
    !delivery.deliveryEvidenceSha256 ||
    projectionSha256 !== delivery.safeProjectionSha256 ||
    canonicalResultBytes.byteLength !== delivery.resultBytes ||
    sha256Hex(canonicalResultBytes) !== delivery.resultSha256
  ) {
    throw new BridgeRequestError(409, "result_evidence_incomplete");
  }
  const result = JobDeliveryResultSchema.parse(
    await input.client.request<JsonValue>({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "deliver_result",
      deviceId: input.config.deviceId,
      operationId,
      idempotencyKey: boundedKey(`result-${delivery.deliveryId}`),
      jobId: delivery.cloudJobId,
      leaseTokenSha256: delivery.leaseTokenSha256,
      expectedRowVersion: delivery.expectedRowVersion,
      deliveryId: delivery.deliveryId,
      resultSha256: delivery.resultSha256,
      acceptanceEvidenceSha256: delivery.acceptanceEvidenceSha256,
      deliveryEvidenceSha256: delivery.deliveryEvidenceSha256,
      safeProjectionSha256: delivery.safeProjectionSha256,
      safeProjection: projection,
      resultBytes: delivery.resultBytes,
    }),
  );
  if (result.jobId !== delivery.cloudJobId) {
    throw new BridgeRequestError(409, "delivery_result_mismatch");
  }
  return result;
}

async function renewLeaseIfNeeded(
  input: {
    client: SignedBridgeClient;
    relay: LocalCloudRelay;
    config: CloudBridgeConfig & { deviceId: string };
  },
  claim: ClaimedJobPayload,
  now: Date,
): Promise<{ leaseTokenSha256: string; rowVersion: number }> {
  const remaining = Date.parse(claim.lease.expiresAt) - now.getTime();
  const total = Date.parse(claim.lease.expiresAt) - Date.parse(claim.lease.leasedAt);
  const original = {
    leaseTokenSha256: sha256Hex(claim.lease.leaseToken),
    rowVersion: claim.lease.rowVersion,
  };
  if (remaining > total / 3) return original;
  const renewed = LeaseRenewalResultSchema.parse(
    await input.client.request<JsonValue>({
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      operation: "renew_lease",
      deviceId: input.config.deviceId,
      operationId: stableOperationId(
        `renew:${input.config.deviceId}:${claim.jobId}:${claim.lease.rowVersion}`,
      ),
      idempotencyKey: boundedKey(`renew-${claim.jobId}-${claim.lease.rowVersion}`),
      jobId: claim.jobId,
      leaseTokenSha256: original.leaseTokenSha256,
      expectedRowVersion: claim.lease.rowVersion,
      leaseSeconds: input.config.leaseSeconds,
    }),
  );
  if (
    renewed.deviceId !== input.config.deviceId ||
    renewed.jobId !== claim.jobId ||
    renewed.leaseTokenSha256 !== original.leaseTokenSha256
  ) {
    throw new BridgeRequestError(409, "lease_renewal_result_mismatch");
  }
  const expiresAt = new Date(renewed.expiresAt);
  await input.relay.persistAuthoritativeJobState({
    cloudJobId: claim.jobId,
    expectedRowVersion: original.rowVersion,
    authoritativeRowVersion: renewed.rowVersion,
    leaseExpiresAt: expiresAt,
  });
  return { leaseTokenSha256: original.leaseTokenSha256, rowVersion: renewed.rowVersion };
}

export async function runBridgeLoop(input: {
  client: SignedBridgeClient;
  relay: LocalCloudRelay;
  config: CloudBridgeConfig & { deviceId: string };
  buildIdentity: string;
  signal: AbortSignal;
  logger: BridgeRuntimeLogger;
  waitForNextPoll?: (delayMs: number, shutdownSignal: AbortSignal) => Promise<void>;
}): Promise<void> {
  const backoff = createPollBackoff({
    activeMs: input.config.activePollMs,
    idleMs: input.config.idlePollMs,
    maximumMs: input.config.maxBackoffMs,
  });

  while (!input.signal.aborted) {
    let delay: number;
    try {
      const result = await runBridgeCycle(input);
      delay = backoff.success(result.hadWork);
      input.logger.info(
        { hadWork: result.hadWork, nextPollMs: delay },
        result.hadWork
          ? "Cloud work reconciled through the local relay."
          : "Cloud mailbox checked.",
      );
    } catch (error) {
      delay = backoff.failure(error instanceof BridgeRequestError ? error.retryAfterMs : undefined);
      input.logger.warn(
        {
          errorName: error instanceof Error ? error.name : "UnknownError",
          safeCode: error instanceof BridgeRequestError ? error.safeCode : "bridge_cycle_failed",
          nextPollMs: delay,
        },
        "Outbound cloud bridge cycle failed closed.",
      );
    }
    await (input.waitForNextPoll ?? abortableDelay)(delay, input.signal);
  }
}

function assertClaimLease(claim: ClaimedJobPayload, deviceId: string, now: Date): void {
  if (claim.lease.deviceId !== deviceId || Date.parse(claim.lease.expiresAt) <= now.getTime()) {
    throw new BridgeRequestError(409, "claim_lease_invalid");
  }
}

function assertServerTimePlausible(serverTime: string, now: Date): void {
  if (Math.abs(Date.parse(serverTime) - now.getTime()) > 5 * 60_000) {
    throw new BridgeRequestError(502, "gateway_clock_skew");
  }
}

function boundedKey(value: string): string {
  return value.length <= 128 ? value : sha256Hex(value);
}

export function assertOwnerActionResultIntegrity(
  commandId: string,
  commandKind: string,
  result: OwnerActionResult,
): void {
  if (result.commandId !== commandId || result.actionKind !== commandKind) {
    throw new BridgeRequestError(409, "owner_action_result_identity_conflict");
  }
  const { resultSha256, ...body } = result;
  if (sha256Hex(canonicalizeJson(body)) !== resultSha256) {
    throw new BridgeRequestError(409, "owner_action_result_checksum_conflict");
  }
}

/** Deterministic RFC 4122-shaped UUID for a persisted/idempotent bridge operation identity. */
export function stableOperationId(identity: string): string {
  const bytes = Buffer.from(sha256Hex(identity).slice(0, 32), "hex");
  bytes[6] = (bytes[6]! & 0x0f) | 0x50;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function nextRetryAt(now: Date, stableIdentity: string): Date {
  const jitter = Number.parseInt(sha256Hex(stableIdentity).slice(0, 4), 16) % 5_000;
  return new Date(now.getTime() + 30_000 + jitter);
}

async function abortableDelay(milliseconds: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return;
  await new Promise<void>((resolve) => {
    const timeout = setTimeout(resolve, milliseconds);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timeout);
        resolve();
      },
      { once: true },
    );
  });
}
