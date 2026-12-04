import { randomUUID } from "node:crypto";

import {
  auditEvents,
  buildCloudBridgeDevicePredicate,
  cloudBridgeDevices,
  cloudControlTombstones,
  buildCloudCommandIdentityPredicate,
  buildCloudControlTombstoneIdentityPredicate,
  buildCloudDeliveryIdentityPredicate,
  buildCloudExtensionSettingsPredicate,
  buildCloudJobMappingPredicate,
  buildCloudLocalResultIdentityPredicate,
  buildCloudImportedUploadIdentityPredicate,
  buildCloudMemberMappingIdentityPredicate,
  buildCloudProcessingProfileIdentityPredicate,
  buildCloudQuotaDefinitionIdentityPredicate,
  buildCloudSourceReleaseIdentityPredicate,
  buildDueCloudCommandPredicate,
  buildDueCloudDeliveryPredicate,
  buildProviderAuthorizationIncidentPredicate,
  buildProviderAuthorizationIdentityPredicate,
  cloudAdminCommands,
  cloudDeliveryOutbox,
  cloudExtensionSettings,
  cloudImportedUploads,
  cloudJobMappings,
  cloudMemberMappings,
  cloudLocalJobProgress,
  cloudLocalResults,
  cloudMailboxCommandReceipts,
  cloudProcessingProfiles,
  cloudQuotaDefinitions,
  cloudProviderExecutionAuthorizations,
  cloudSourceReleases,
  loadCloudRelayQueueSummary,
  workspaces,
  type Database,
} from "@agng/db";
import { CloudPrivateStorage } from "@agng/shared";
import {
  LocalMailboxOwnerCommandSchema,
  LocalAcceptanceEvidenceSchema,
  DeliveryEvidenceSchema,
  ControlSnapshotProjectionSchema,
  ImmutableClaimedJobPayloadSchema,
  JobEventSchema,
  OwnerControlCommandSchema,
  ProviderAuthorizationReleaseResolutionSchema,
  ProviderExecutionAuthorizationSchema,
  ProviderExecutionExpiredUnusedSchema,
  ProviderExecutionAbortSchema,
  ProviderExecutionStartSchema,
  ProviderExecutionSettlementSchema,
  ProviderExecutionUncertaintySchema,
  PseudonymousLocalDeletionCommandSchema,
  SafeResultProjectionSchema,
  canonicalProcessingProfileDefinition,
  canonicalQuotaDefinition,
  canonicalSourceReleaseDefinition,
  canonicalizeJson,
  sha256Hex,
  type ClaimedJobPayload,
  type ControlSnapshotProjection,
  type JobEvent,
  type JsonValue,
  type OwnerControlCommand,
  type ProviderExecutionSettlement,
} from "@agng/cloud-contracts";

import {
  LocalRelayConflictError,
  type LocalDelivery,
  type LocalQueueCancellation,
  type LocalRelayStore,
  type StoredLocalAcceptance,
} from "./local-relay.js";
import type { PseudonymousLocalDeletionAdapter } from "./pseudonymous-local-deletion.js";
import { cleanupOwnerMemberExports, persistOwnerMemberExport } from "./owner-export-store.js";

const CANCELLED_CANONICAL_DELIVERY_STATES = new Set([
  "pending",
  "delivering",
  "retryable",
  "failed_terminal",
]);

export function buildCancelledCanonicalSuppression(input: {
  result:
    | Pick<typeof cloudLocalResults.$inferSelect, "id" | "deletedAt" | "safeProjection">
    | undefined;
  outboxes: readonly Pick<
    typeof cloudDeliveryOutbox.$inferSelect,
    "id" | "status" | "deliveredAt" | "rowVersion" | "safeProjection"
  >[];
  observedAt: Date;
}) {
  const outboxes = input.outboxes
    .filter(
      (outbox) =>
        outbox.deliveredAt === null && CANCELLED_CANONICAL_DELIVERY_STATES.has(outbox.status),
    )
    .map((outbox) => ({
      id: outbox.id,
      patch: {
        status: "deleted" as const,
        cloudLocalResultId: null,
        safeProjection: {},
        lastSafeErrorCode: "cancelled_before_delivery",
        rowVersion: outbox.rowVersion + 1,
        updatedAt: input.observedAt,
      },
    }));
  return {
    ...(input.result
      ? {
          result: {
            id: input.result.id,
            patch: {
              deletedAt: input.result.deletedAt ?? input.observedAt,
              safeProjection: {},
            },
          },
        }
      : {}),
    outboxes,
  };
}

export async function deleteCancelledCanonicalArtifacts(input: {
  storage: Pick<CloudPrivateStorage, "canonicalArtifactLocator" | "delete">;
  memberTenantId: string;
  cloudJobId: string;
  resultSha256: string;
  provenanceSha256: string;
  resultStorageLocator: string;
  provenanceStorageLocator: string;
}): Promise<number> {
  const expectedResultLocator = input.storage.canonicalArtifactLocator({
    memberTenantId: input.memberTenantId,
    cloudJobId: input.cloudJobId,
    kind: "result",
    expectedSha256: input.resultSha256,
  });
  const expectedProvenanceLocator = input.storage.canonicalArtifactLocator({
    memberTenantId: input.memberTenantId,
    cloudJobId: input.cloudJobId,
    kind: "provenance",
    expectedSha256: input.provenanceSha256,
  });
  if (
    input.resultStorageLocator !== expectedResultLocator ||
    input.provenanceStorageLocator !== expectedProvenanceLocator
  ) {
    throw new LocalRelayConflictError("cancelled_canonical_storage_binding_mismatch");
  }
  await input.storage.delete(expectedResultLocator);
  await input.storage.delete(expectedProvenanceLocator);
  return 2;
}

export async function reconcileCancelledCanonicalResultCleanup(
  input: Parameters<typeof deleteCancelledCanonicalArtifacts>[0] & {
    finalizeTombstone: () => Promise<number>;
  },
): Promise<{ removedFiles: number; removedRows: number }> {
  const removedFiles = await deleteCancelledCanonicalArtifacts(input);
  const removedRows = await input.finalizeTombstone();
  return { removedFiles, removedRows };
}

export function createPostgresLocalRelayStore(input: {
  db: Database;
  ownerTenantId: string;
  deviceId: string;
  keyVersion: number;
  ownerExportDirectory: string;
  deletion?: PseudonymousLocalDeletionAdapter;
  privateStorage?: CloudPrivateStorage;
  now?: () => Date;
}): LocalRelayStore {
  const now = input.now ?? (() => new Date());
  const privateStorage = input.privateStorage ?? new CloudPrivateStorage();
  return {
    assertReady() {
      assertUuid(input.ownerTenantId, "owner tenant ID");
      assertUuid(input.deviceId, "bridge device ID");
      if (!Number.isSafeInteger(input.keyVersion) || input.keyVersion < 1) {
        throw new TypeError("bridge key version must be a positive integer.");
      }
    },
    async resolveAcceptance({ claim, claimEnvelopeSha256 }) {
      return input.db.transaction(async (transaction) => {
        const member = await transaction.query.cloudMemberMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudMemberId, claim.internalMemberId),
            ),
        });
        if (!member || member.accountStatus !== "active" || member.deletedAt) {
          throw new LocalRelayConflictError("cloud_member_not_active");
        }
        if (member.memberTenantId === input.ownerTenantId) {
          throw new LocalRelayConflictError("owner_tenant_import_forbidden");
        }
        if (
          await isControlResourceTombstoned(
            transaction,
            input.ownerTenantId,
            "member",
            claim.internalMemberId,
            0,
          )
        ) {
          throw new LocalRelayConflictError("cloud_member_tombstoned");
        }
        if (
          await isControlResourceTombstoned(
            transaction,
            input.ownerTenantId,
            "job",
            claim.jobId,
            claim.lease.rowVersion,
          )
        ) {
          throw new LocalRelayConflictError("cloud_job_tombstoned");
        }
        for (const upload of claim.uploads) {
          if (
            await isControlResourceTombstoned(
              transaction,
              input.ownerTenantId,
              "upload",
              upload.uploadId,
              0,
            )
          ) {
            throw new LocalRelayConflictError("cloud_upload_tombstoned");
          }
        }
        if (
          !member.quotaProfileId ||
          !member.quotaProfileNumber ||
          !member.quotaDefinitionChecksum
        ) {
          throw new LocalRelayConflictError("cloud_member_quota_not_active");
        }
        const quota = await transaction.query.cloudQuotaDefinitions.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.publicQuotaProfileId, member.quotaProfileId!),
              operators.eq(table.version, member.quotaProfileNumber!),
              operators.eq(table.definitionSha256, member.quotaDefinitionChecksum!),
              operators.eq(table.status, "active"),
            ),
        });
        if (!quota) throw new LocalRelayConflictError("cloud_member_quota_not_active");
        if (
          sha256Hex(
            canonicalQuotaDefinition(
              quota.definition as Parameters<typeof canonicalQuotaDefinition>[0],
            ),
          ) !== quota.definitionSha256
        ) {
          throw new LocalRelayConflictError("cloud_member_quota_checksum_conflict");
        }

        const existingByJob = await transaction.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudJobId, claim.jobId),
            ),
        });
        const existingByKey = await transaction.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudMemberMappingId, member.id),
              operators.eq(table.cloudIdempotencyKey, claim.idempotencyKey),
            ),
        });
        const existing = existingByJob ?? existingByKey;
        if (existing) {
          assertExistingAcceptance(existing, member.id, claim, claimEnvelopeSha256);
          await transaction
            .update(cloudJobMappings)
            .set({
              leaseTokenSha256: sha256Hex(claim.lease.leaseToken),
              leaseRowVersion: claim.lease.rowVersion,
              leaseExpiresAt: new Date(claim.lease.expiresAt),
              updatedAt: now(),
            })
            .where(buildCloudJobMappingPredicate(input.ownerTenantId, claim.jobId));
          return {
            acceptance: toStoredAcceptance(existing, member.memberTenantId),
            duplicate: true,
          };
        }

        const profile = await transaction.query.cloudProcessingProfiles.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.publicProfileId, claim.frozenProfile.profileId),
              operators.eq(table.version, claim.frozenProfile.profileVersion),
              operators.eq(table.profileSha256, claim.frozenProfile.profileChecksum),
              operators.eq(table.status, "active"),
            ),
        });
        if (!profile) throw new LocalRelayConflictError("processing_profile_not_active");
        if (
          !profile.exactDefinition ||
          sha256Hex(
            canonicalProcessingProfileDefinition(
              profile.exactDefinition as Parameters<typeof canonicalProcessingProfileDefinition>[0],
            ),
          ) !== profile.profileSha256
        ) {
          throw new LocalRelayConflictError("processing_profile_definition_conflict");
        }

        const sourceReleaseId = await resolveSourceReleaseId(
          transaction,
          input.ownerTenantId,
          claim,
        );
        const localRunId = randomUUID();
        const { lease, ...immutableClaim } = claim;
        void lease;
        const claimEnvelope = JSON.parse(canonicalizeJson(immutableClaim as JsonValue)) as Record<
          string,
          unknown
        >;
        const [created] = await transaction
          .insert(cloudJobMappings)
          .values({
            tenantId: input.ownerTenantId,
            cloudMemberMappingId: member.id,
            cloudJobId: claim.jobId,
            cloudIdempotencyKey: claim.idempotencyKey,
            requestKind: claim.requestKind === "source_bounded_question" ? "chat" : "artifact",
            requestSha256: claim.canonicalRequestSha256,
            claimEnvelopeSha256,
            claimEnvelope,
            processingProfileId: profile.id,
            ...(sourceReleaseId ? { sourceReleaseId } : {}),
            localRunKind: claim.requestKind === "source_bounded_question" ? "chat" : "artifact",
            localRunId,
            leaseTokenSha256: sha256Hex(claim.lease.leaseToken),
            leaseRowVersion: claim.lease.rowVersion,
            leaseExpiresAt: new Date(claim.lease.expiresAt),
            status: "received",
          })
          .onConflictDoNothing()
          .returning();
        if (created) {
          return {
            acceptance: toStoredAcceptance(created, member.memberTenantId),
            duplicate: false,
          };
        }
        const raced = await transaction.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.or(
                operators.eq(table.cloudJobId, claim.jobId),
                operators.and(
                  operators.eq(table.cloudMemberMappingId, member.id),
                  operators.eq(table.cloudIdempotencyKey, claim.idempotencyKey),
                ),
              ),
            ),
        });
        if (!raced) throw new Error("Cloud acceptance conflict could not be reconciled.");
        assertExistingAcceptance(raced, member.id, claim, claimEnvelopeSha256);
        await transaction
          .update(cloudJobMappings)
          .set({
            leaseTokenSha256: sha256Hex(claim.lease.leaseToken),
            leaseRowVersion: claim.lease.rowVersion,
            leaseExpiresAt: new Date(claim.lease.expiresAt),
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, claim.jobId));
        return { acceptance: toStoredAcceptance(raced, member.memberTenantId), duplicate: true };
      });
    },
    async markQueued({ cloudJobId, cloudIdempotencyKey, claimEnvelopeSha256, queueJobId }) {
      return input.db.transaction(async (transaction) => {
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(
            buildCloudJobMappingPredicate(input.ownerTenantId, cloudJobId, cloudIdempotencyKey),
          )
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        if (mapping.claimEnvelopeSha256 !== claimEnvelopeSha256) {
          throw new LocalRelayConflictError("cloud_claim_hash_conflict");
        }
        if (mapping.queueJobId && mapping.queueJobId !== queueJobId) {
          throw new LocalRelayConflictError("local_queue_identity_conflict");
        }
        if (["cancelled", "failed", "deleting", "deleted"].includes(mapping.status)) {
          throw new LocalRelayConflictError("cloud_claim_not_eligible");
        }
        if (!mapping.queueJobId) {
          const acceptedAt = mapping.acceptedAt ?? now();
          if (!mapping.localRunId) {
            throw new LocalRelayConflictError("local_run_identity_missing");
          }
          const localMappingKeySha256 = sha256Hex(
            canonicalizeJson({
              mappingVersion: "agng-local-mapping-v1",
              mappingId: mapping.id,
              ownerTenantId: input.ownerTenantId,
              cloudMemberMappingId: mapping.cloudMemberMappingId,
              cloudJobId: mapping.cloudJobId,
              localRunId: mapping.localRunId,
              queueJobId,
              claimEnvelopeSha256,
            }),
          );
          const claimMemberId = mapping.claimEnvelope.internalMemberId;
          if (typeof claimMemberId !== "string") {
            throw new LocalRelayConflictError("claim_member_identity_missing");
          }
          const acceptanceEvidence = LocalAcceptanceEvidenceSchema.parse({
            evidenceVersion: "agng-local-acceptance-v1",
            protocolVersion: "1.0.0",
            evidenceId: mapping.id,
            jobId: mapping.cloudJobId,
            internalMemberId: claimMemberId,
            deviceId: input.deviceId,
            keyVersion: input.keyVersion,
            leaseTokenSha256: mapping.leaseTokenSha256,
            jobEnvelopeSha256: claimEnvelopeSha256,
            localMappingKeySha256,
            outcome: "accepted_local",
            acceptedAt: acceptedAt.toISOString(),
          });
          const acceptanceEvidenceSha256 = sha256Hex(canonicalizeJson(acceptanceEvidence));
          await transaction
            .update(cloudJobMappings)
            .set({
              queueJobId,
              localMappingKeySha256,
              acceptanceEvidenceSha256,
              status: "queued_local",
              acceptedAt,
              updatedAt: now(),
            })
            .where(
              buildCloudJobMappingPredicate(input.ownerTenantId, cloudJobId, cloudIdempotencyKey),
            );
          await transaction
            .update(cloudExtensionSettings)
            .set({ lastSuccessfulClaimAt: acceptedAt, updatedAt: now() })
            .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
        }
        const member = await transaction.query.cloudMemberMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, mapping.cloudMemberMappingId),
            ),
        });
        if (!member) throw new LocalRelayConflictError("cloud_member_mapping_missing");
        return toStoredAcceptance(
          await loadUpdatedMapping(transaction, input.ownerTenantId, cloudJobId),
          member.memberTenantId,
        );
      });
    },
    async appendProgress(event) {
      await input.db.transaction(async (transaction) => {
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, event.jobId))
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        if (event.sequence <= mapping.lastEventSequence) {
          const prior = await transaction.query.cloudLocalJobProgress.findFirst({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobMappingId, mapping.id),
                operators.eq(table.eventSequence, event.sequence),
              ),
          });
          if (
            !prior ||
            sha256Hex(canonicalizeJson(progressProjection(prior, event.jobId))) !==
              progressHash(event)
          ) {
            throw new LocalRelayConflictError("progress_sequence_conflict");
          }
          return;
        }
        if (event.sequence !== mapping.lastEventSequence + 1) {
          throw new LocalRelayConflictError("progress_sequence_gap");
        }
        await transaction.insert(cloudLocalJobProgress).values({
          tenantId: input.ownerTenantId,
          cloudJobMappingId: mapping.id,
          eventSequence: event.sequence,
          state: event.state,
          safeCode: event.safeCode,
          safeMessage: event.safeMessage,
          ...(event.progressPercent === undefined
            ? {}
            : { progressPercent: event.progressPercent }),
          retryable: event.retryable,
          occurredAt: new Date(event.occurredAt),
        });
        const projection = event as JsonValue;
        await transaction
          .insert(cloudDeliveryOutbox)
          .values({
            tenantId: input.ownerTenantId,
            cloudJobMappingId: mapping.id,
            deliveryIdempotencyKey: `progress:${event.jobId}:${event.sequence}`,
            eventKind: "progress",
            safeProjection: event,
            payloadSha256: sha256Hex(canonicalizeJson(projection)),
          })
          .onConflictDoNothing();
        await transaction
          .update(cloudJobMappings)
          .set({
            lastEventSequence: event.sequence,
            status: localStatusForEvent(event.state),
            ...(event.state === "completed" ? { completedAt: new Date(event.occurredAt) } : {}),
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, event.jobId));
      });
    },
    async pendingDeliveries(limit) {
      const due = await input.db
        .select()
        .from(cloudDeliveryOutbox)
        .where(buildDueCloudDeliveryPredicate(input.ownerTenantId, now()))
        .orderBy(cloudDeliveryOutbox.nextAttemptAt, cloudDeliveryOutbox.createdAt)
        .limit(limit);
      const deliveries: LocalDelivery[] = [];
      for (const outbox of due) {
        const mapping = await input.db.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, outbox.cloudJobMappingId),
            ),
        });
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        if (mapping.cancellationRequestedAt || mapping.status === "cancelled") continue;
        if (outbox.eventKind === "progress") {
          const sequence = readProjectionSequence(outbox.safeProjection);
          deliveries.push({
            deliveryId: outbox.id,
            cloudJobId: mapping.cloudJobId,
            kind: "progress",
            payloadSha256: outbox.payloadSha256,
            safeProjection: outbox.safeProjection as JsonValue,
            leaseTokenSha256: mapping.leaseTokenSha256,
            expectedRowVersion: mapping.leaseRowVersion,
            eventSequence: sequence,
          });
          continue;
        }
        if (outbox.eventKind !== "result" || !outbox.cloudLocalResultId) {
          throw new LocalRelayConflictError("delivery_projection_invalid");
        }
        const result = await input.db.query.cloudLocalResults.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, outbox.cloudLocalResultId!),
              operators.isNull(table.deletedAt),
            ),
        });
        if (!result) throw new LocalRelayConflictError("canonical_result_missing");
        const providerAuthorization =
          await input.db.query.cloudProviderExecutionAuthorizations.findFirst({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobMappingId, mapping.id),
              ),
          });
        if (!providerAuthorization) {
          throw new LocalRelayConflictError("provider_authorization_request_missing");
        }
        if (providerAuthorization.status !== "settled") continue;
        const resultPendingProgress = await input.db.query.cloudLocalJobProgress.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudJobMappingId, mapping.id),
              operators.eq(table.state, "result_pending_delivery"),
            ),
          orderBy: (table, operators) => [operators.desc(table.eventSequence)],
        });
        if (!resultPendingProgress) continue;
        const progressDelivery = await input.db.query.cloudDeliveryOutbox.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(
                table.deliveryIdempotencyKey,
                `progress:${mapping.cloudJobId}:${resultPendingProgress.eventSequence}`,
              ),
            ),
        });
        if (progressDelivery?.status !== "delivered") continue;
        deliveries.push({
          deliveryId: outbox.id,
          cloudJobId: mapping.cloudJobId,
          kind: "result",
          payloadSha256: outbox.payloadSha256,
          safeProjection: result.safeProjection as JsonValue,
          leaseTokenSha256: mapping.leaseTokenSha256,
          expectedRowVersion: mapping.leaseRowVersion,
          resultSha256: result.resultSha256,
          provenanceSha256: result.provenanceSha256,
          resultBytes: result.resultBytes,
          acceptanceEvidenceSha256: result.acceptanceEvidenceSha256,
          deliveryEvidenceSha256: result.deliveryEvidenceSha256,
          safeProjectionSha256: result.projectionSha256,
        });
      }
      return deliveries;
    },
    async persistAuthoritativeJobState({
      cloudJobId,
      expectedRowVersion,
      authoritativeRowVersion,
      leaseExpiresAt,
    }) {
      await input.db.transaction(async (transaction) => {
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, cloudJobId))
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        assertAuthoritativeRowVersion(
          mapping.leaseRowVersion,
          expectedRowVersion,
          authoritativeRowVersion,
        );
        if (
          leaseExpiresAt !== undefined &&
          (!Number.isFinite(leaseExpiresAt.getTime()) ||
            leaseExpiresAt.getTime() < mapping.leaseExpiresAt.getTime())
        ) {
          throw new LocalRelayConflictError("authoritative_lease_expiry_invalid");
        }
        if (
          mapping.leaseRowVersion === authoritativeRowVersion &&
          (leaseExpiresAt === undefined ||
            mapping.leaseExpiresAt.getTime() === leaseExpiresAt.getTime())
        ) {
          return;
        }
        await transaction
          .update(cloudJobMappings)
          .set({
            leaseRowVersion: authoritativeRowVersion,
            ...(leaseExpiresAt === undefined ? {} : { leaseExpiresAt }),
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, cloudJobId));
      });
    },
    async markDelivered({ deliveryId, expectedRowVersion, authoritativeRowVersion }) {
      await input.db.transaction(async (transaction) => {
        const [delivery] = await transaction
          .select()
          .from(cloudDeliveryOutbox)
          .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, deliveryId))
          .limit(1)
          .for("update");
        if (!delivery) throw new LocalRelayConflictError("delivery_missing");
        const mappingIdentity = await transaction.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, delivery.cloudJobMappingId),
            ),
        });
        if (!mappingIdentity) throw new LocalRelayConflictError("cloud_acceptance_missing");
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, mappingIdentity.cloudJobId))
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        assertAuthoritativeRowVersion(
          mapping.leaseRowVersion,
          expectedRowVersion,
          authoritativeRowVersion,
        );
        if (delivery.deliveredAt) {
          if (mapping.leaseRowVersion !== authoritativeRowVersion) {
            await transaction
              .update(cloudJobMappings)
              .set({ leaseRowVersion: authoritativeRowVersion, updatedAt: now() })
              .where(buildCloudJobMappingPredicate(input.ownerTenantId, mapping.cloudJobId));
          }
          return;
        }
        await transaction
          .update(cloudDeliveryOutbox)
          .set({
            status: "delivered",
            deliveredAt: now(),
            updatedAt: now(),
            rowVersion: delivery.rowVersion + 1,
          })
          .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, deliveryId));
        await transaction
          .update(cloudJobMappings)
          .set({
            leaseRowVersion: authoritativeRowVersion,
            ...(delivery.eventKind === "result"
              ? { status: "completed" as const, completedAt: now() }
              : {}),
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, mapping.cloudJobId));
        await transaction
          .update(cloudExtensionSettings)
          .set({ lastSuccessfulDeliveryAt: now(), updatedAt: now() })
          .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
      });
    },
    async markDeliveryRetry({ deliveryId, safeErrorCode, nextAttemptAt }) {
      await input.db.transaction(async (transaction) => {
        const [delivery] = await transaction
          .select()
          .from(cloudDeliveryOutbox)
          .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, deliveryId))
          .limit(1)
          .for("update");
        if (!delivery || delivery.deliveredAt) return;
        // A canonical local result/progress projection is durable and must remain deliverable
        // across arbitrarily long cloud/network outages. The schema keeps this bounded counter
        // for operator visibility, but reaching the display ceiling must never discard the
        // outbox item: reconciliation may still issue a fresh lease after a Mac sleep/wake.
        const attemptCount = Math.min(delivery.attemptCount + 1, 20);
        await transaction
          .update(cloudDeliveryOutbox)
          .set({
            attemptCount,
            status: "retryable",
            nextAttemptAt,
            lastSafeErrorCode: safeError(safeErrorCode),
            rowVersion: delivery.rowVersion + 1,
            updatedAt: now(),
          })
          .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, deliveryId));
      });
    },
    async heartbeatSummary() {
      const summary = await loadCloudRelayQueueSummary(input.db, input.ownerTenantId);
      return {
        ...summary,
        capacity: summary.running > 0 ? "busy" : "available",
      };
    },
    async markHeartbeat(at) {
      if (!Number.isFinite(at.getTime())) throw new TypeError("Heartbeat time must be finite.");
      await input.db
        .update(cloudExtensionSettings)
        .set({ lastSignedHeartbeatAt: at, updatedAt: now() })
        .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
    },
    async pendingProviderAuthorizations(limit) {
      const requests = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "requested"),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const pending = [];
      for (const request of requests) {
        try {
          const context = await loadProviderContext(
            input.db,
            input.ownerTenantId,
            request.cloudJobMappingId,
          );
          assertProviderRequestEligible(request, context, now());
          pending.push({
            localAuthorizationId: request.id,
            cloudJobId: context.mapping.cloudJobId,
            idempotencyKey: request.requestIdempotencyKey,
            leaseTokenSha256: context.mapping.leaseTokenSha256,
            expectedRowVersion: context.mapping.leaseRowVersion,
            claimEnvelopeSha256: request.claimEnvelopeSha256,
            frozenProfile: context.claim.frozenProfile,
            requestKind: context.claim.requestKind,
            modelPolicyId: request.modelPolicyId,
            modelPolicyChecksum: request.modelPolicyChecksum,
            maximumInputTokens: request.maximumInputTokens,
            maximumOutputTokens: request.maximumOutputTokens,
            maximumTotalTokens: request.maximumTotalTokens,
            maximumMicrousd: request.maximumMicrousd,
          });
        } catch (error) {
          const safeCode =
            error instanceof LocalRelayConflictError
              ? error.safeCode
              : "provider_authorization_local_recheck_failed";
          await input.db
            .update(cloudProviderExecutionAuthorizations)
            .set({
              status: "denied",
              lastSafeErrorCode: safeError(safeCode),
              rowVersion: request.rowVersion + 1,
              updatedAt: now(),
            })
            .where(buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, request.id));
        }
      }
      return pending;
    },
    async markProviderAuthorized({ localAuthorizationId, authorization: authorizationInput }) {
      const authorization = ProviderExecutionAuthorizationSchema.parse(authorizationInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        assertProviderAuthorizationMatches(request, context, authorization, input.deviceId, now());
        if (request.status === "authorized") {
          if (
            request.providerAuthorizationId !== authorization.authorizationId ||
            request.providerAuthorizationSha256 !== authorization.authorizationSha256 ||
            request.providerModel !== authorization.modelPolicy.model ||
            request.inputMicrousdPerMillionTokens !==
              authorization.modelPolicy.inputMicrousdPerMillionTokens ||
            request.outputMicrousdPerMillionTokens !==
              authorization.modelPolicy.outputMicrousdPerMillionTokens
          ) {
            throw new LocalRelayConflictError("provider_authorization_idempotency_conflict");
          }
          return;
        }
        if (request.status !== "requested") {
          throw new LocalRelayConflictError("provider_authorization_state_conflict");
        }
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            providerAuthorizationId: authorization.authorizationId,
            providerAuthorizationSha256: authorization.authorizationSha256,
            authorizedJobRowVersion: authorization.authorizedJobRowVersion,
            providerModel: authorization.modelPolicy.model,
            inputMicrousdPerMillionTokens: authorization.modelPolicy.inputMicrousdPerMillionTokens,
            outputMicrousdPerMillionTokens:
              authorization.modelPolicy.outputMicrousdPerMillionTokens,
            expiresAt: new Date(authorization.expiresAt),
            status: "authorized",
            authorizedAt: now(),
            lastSafeErrorCode: null,
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
      });
    },
    async markProviderAuthorizationRetry({ localAuthorizationId, safeErrorCode, nextAttemptAt }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "requested",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async pendingProviderStarts(limit) {
      const requests = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "start_requested"),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const starts = [];
      for (const request of requests) {
        const context = await loadProviderContext(
          input.db,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          !request.providerAuthorizationId ||
          !request.providerAuthorizationSha256 ||
          !request.leaseTokenSha256 ||
          request.authorizedJobRowVersion === null ||
          !request.providerRequestSha256 ||
          !request.expiresAt
        ) {
          throw new LocalRelayConflictError("provider_start_evidence_incomplete");
        }
        const expired = request.expiresAt.getTime() <= now().getTime();
        if (!expired) {
          try {
            assertProviderRequestEligible(request, context, now());
          } catch {
            // Before expiry, do not ask cloud to start after a local cancellation, pause, profile
            // change, or deletion race. After expiry, retry the exact begin operation only to
            // reconcile whether the cloud start fence had already committed.
            continue;
          }
          if (context.mapping.leaseRowVersion !== request.authorizedJobRowVersion) continue;
        }
        starts.push({
          localAuthorizationId: request.id,
          cloudJobId: context.mapping.cloudJobId,
          idempotencyKey: `provider-start:${request.id}`,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.authorizedJobRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
        });
      }
      return starts;
    },
    async markProviderStartAuthorized({ localAuthorizationId, operationId, start: startInput }) {
      const start = ProviderExecutionStartSchema.parse(startInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          start.authorizationId !== request.providerAuthorizationId ||
          start.jobId !== context.mapping.cloudJobId ||
          start.providerRequestSha256 !== request.providerRequestSha256
        ) {
          throw new LocalRelayConflictError("provider_start_receipt_mismatch");
        }
        const receiptSha256 = sha256Hex(canonicalizeJson(start));
        if (
          [
            "start_authorized",
            "abort_requested",
            "started",
            "settlement_pending",
            "settled",
          ].includes(request.status)
        ) {
          if (
            request.providerStartOperationId !== operationId ||
            request.providerStartReceiptSha256 !== receiptSha256 ||
            request.cloudStartedAt?.toISOString() !== start.startedAt
          ) {
            throw new LocalRelayConflictError("provider_start_idempotency_conflict");
          }
          return;
        }
        if (request.status !== "start_requested") {
          throw new LocalRelayConflictError("provider_start_state_conflict");
        }
        let locallyEligible = true;
        try {
          assertProviderRequestEligible(request, context, now());
        } catch {
          locallyEligible = false;
        }
        const persistencePatch = buildProviderStartPersistencePatch({
          locallyEligible,
          localAuthorizationId: request.id,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          cloudJobId: context.mapping.cloudJobId,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerRequestSha256: request.providerRequestSha256,
          providerStartOperationId: operationId,
          providerStartReceiptSha256: receiptSha256,
          cloudStartedAt: start.startedAt,
          rowVersion: request.rowVersion,
          at: now(),
        });
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set(persistencePatch)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
      });
    },
    async markProviderStartExpiredUnused({
      localAuthorizationId,
      operationId,
      resolution: resolutionInput,
    }) {
      const resolution = ProviderExecutionExpiredUnusedSchema.parse(resolutionInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          resolution.authorizationId !== request.providerAuthorizationId ||
          resolution.jobId !== context.mapping.cloudJobId ||
          resolution.providerRequestSha256 !== request.providerRequestSha256 ||
          !request.expiresAt ||
          Date.parse(resolution.resolvedAt) < request.expiresAt.getTime()
        ) {
          throw new LocalRelayConflictError("provider_start_resolution_mismatch");
        }
        const resolutionSha256 = sha256Hex(canonicalizeJson(resolution));
        if (request.status === "release_requested" || request.status === "expired") {
          if (
            request.providerStartOperationId !== operationId ||
            request.providerStartResolutionSha256 !== resolutionSha256
          ) {
            throw new LocalRelayConflictError("provider_start_resolution_idempotency_conflict");
          }
          return;
        }
        if (
          request.status !== "start_requested" ||
          request.providerStartReceiptSha256 ||
          request.cloudStartedAt ||
          request.startedAt
        ) {
          throw new LocalRelayConflictError("provider_start_resolution_state_conflict");
        }
        const releaseEvidenceSha256 = providerReleaseEvidenceSha256(request, context);
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            status: "release_requested",
            providerStartOperationId: operationId,
            providerStartResolutionSha256: resolutionSha256,
            providerStartResolvedAt: new Date(resolution.resolvedAt),
            releaseEvidenceSha256,
            nextAttemptAt: now(),
            attemptCount: 0,
            lastSafeErrorCode: null,
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
      });
    },
    async markProviderStartRetry({ localAuthorizationId, safeErrorCode, nextAttemptAt }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "start_requested",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async pendingProviderAborts(limit) {
      const requests = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "abort_requested"),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const pending = [];
      for (const request of requests) {
        const context = await loadProviderContext(
          input.db,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          !request.providerAuthorizationId ||
          !request.providerAuthorizationSha256 ||
          !request.leaseTokenSha256 ||
          request.authorizedJobRowVersion === null ||
          !request.providerRequestSha256 ||
          !request.abortEvidenceSha256 ||
          !request.providerStartReceiptSha256 ||
          !request.cloudStartedAt ||
          request.startedAt
        ) {
          throw new LocalRelayConflictError("provider_abort_evidence_incomplete");
        }
        pending.push({
          localAuthorizationId: request.id,
          cloudJobId: context.mapping.cloudJobId,
          idempotencyKey: `provider-abort:${request.id}`,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.authorizedJobRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
          abortEvidenceSha256: request.abortEvidenceSha256,
        });
      }
      return pending;
    },
    async markProviderAborted({ localAuthorizationId, operationId, abort: abortInput }) {
      const abort = ProviderExecutionAbortSchema.parse(abortInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          abort.authorizationId !== request.providerAuthorizationId ||
          abort.jobId !== context.mapping.cloudJobId ||
          abort.abortEvidenceSha256 !== request.abortEvidenceSha256
        ) {
          throw new LocalRelayConflictError("provider_abort_receipt_mismatch");
        }
        const receiptSha256 = sha256Hex(canonicalizeJson(abort));
        if (request.status === "aborted") {
          if (
            request.abortOperationId !== operationId ||
            request.abortReceiptSha256 !== receiptSha256 ||
            request.abortedAt?.toISOString() !== abort.abortedAt
          ) {
            throw new LocalRelayConflictError("provider_abort_idempotency_conflict");
          }
          return;
        }
        if (request.status !== "abort_requested" || request.startedAt) {
          throw new LocalRelayConflictError("provider_abort_state_conflict");
        }
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            status: "aborted",
            abortOperationId: operationId,
            abortReceiptSha256: receiptSha256,
            abortedAt: new Date(abort.abortedAt),
            attemptCount: 0,
            lastSafeErrorCode: null,
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
      });
    },
    async markProviderAbortRetry({ localAuthorizationId, safeErrorCode, nextAttemptAt }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "abort_requested",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async pendingProviderAuthorizationReleases(limit) {
      const expired = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "authorized"),
            operators.lte(table.expiresAt, now()),
          ),
        orderBy: (table, operators) => [operators.asc(table.expiresAt)],
        limit,
      });
      for (const candidate of expired) {
        await input.db.transaction(async (transaction) => {
          const [request] = await transaction
            .select()
            .from(cloudProviderExecutionAuthorizations)
            .where(buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, candidate.id))
            .limit(1)
            .for("update");
          if (
            !request ||
            request.status !== "authorized" ||
            !request.expiresAt ||
            request.expiresAt.getTime() > now().getTime() ||
            request.providerStartReceiptSha256 ||
            request.cloudStartedAt
          ) {
            return;
          }
          const context = await loadProviderContext(
            transaction,
            input.ownerTenantId,
            request.cloudJobMappingId,
          );
          if (
            !request.providerAuthorizationId ||
            !request.providerAuthorizationSha256 ||
            request.authorizedJobRowVersion === null
          ) {
            throw new LocalRelayConflictError("provider_release_evidence_incomplete");
          }
          const releaseEvidenceSha256 = providerReleaseEvidenceSha256(request, context);
          await transaction
            .update(cloudProviderExecutionAuthorizations)
            .set({
              status: "release_requested",
              releaseEvidenceSha256,
              nextAttemptAt: now(),
              lastSafeErrorCode: null,
              rowVersion: request.rowVersion + 1,
              updatedAt: now(),
            })
            .where(buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, request.id));
        });
      }

      const releases = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "release_requested"),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const pending = [];
      for (const request of releases) {
        const context = await loadProviderContext(
          input.db,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          !request.providerAuthorizationId ||
          !request.providerAuthorizationSha256 ||
          !request.leaseTokenSha256 ||
          request.authorizedJobRowVersion === null ||
          !request.releaseEvidenceSha256
        ) {
          throw new LocalRelayConflictError("provider_release_evidence_incomplete");
        }
        pending.push({
          localAuthorizationId: request.id,
          cloudJobId: context.mapping.cloudJobId,
          idempotencyKey: `provider-release:${request.id}`,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.authorizedJobRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          releaseEvidenceSha256: request.releaseEvidenceSha256,
        });
      }
      return pending;
    },
    async markProviderAuthorizationReleased({
      localAuthorizationId,
      operationId,
      release: releaseInput,
    }) {
      const release = ProviderAuthorizationReleaseResolutionSchema.parse(releaseInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          release.authorizationId !== request.providerAuthorizationId ||
          release.jobId !== context.mapping.cloudJobId ||
          release.releaseReason !== "expired_unused" ||
          release.releaseEvidenceSha256 !== request.releaseEvidenceSha256
        ) {
          throw new LocalRelayConflictError("provider_release_receipt_mismatch");
        }
        const receiptSha256 = sha256Hex(canonicalizeJson(release));
        if (request.status === "expired") {
          if (
            request.releaseOperationId !== operationId ||
            request.releaseReceiptSha256 !== receiptSha256 ||
            request.releasedAt?.toISOString() !== release.releasedAt
          ) {
            throw new LocalRelayConflictError("provider_release_idempotency_conflict");
          }
          return;
        }
        if (request.status !== "release_requested") {
          throw new LocalRelayConflictError("provider_release_state_conflict");
        }
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            status: "expired",
            releaseOperationId: operationId,
            releaseReceiptSha256: receiptSha256,
            releasedAt: new Date(release.releasedAt),
            lastSafeErrorCode: null,
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
      });
    },
    async markProviderAuthorizationReleaseRetry({
      localAuthorizationId,
      safeErrorCode,
      nextAttemptAt,
    }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "release_requested",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async pendingProviderSettlements(limit) {
      const requests = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "settlement_pending"),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const settlements = [];
      for (const request of requests) {
        const context = await loadProviderContext(
          input.db,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          !request.providerAuthorizationId ||
          !request.providerAuthorizationSha256 ||
          !request.leaseTokenSha256 ||
          request.authorizedJobRowVersion === null ||
          request.settlementJobRowVersion === null ||
          !request.providerRequestSha256 ||
          !request.providerResultSha256 ||
          request.inputTokens === null ||
          request.outputTokens === null ||
          request.totalTokens === null ||
          request.actualMicrousd === null
        ) {
          throw new LocalRelayConflictError("provider_settlement_evidence_incomplete");
        }
        settlements.push({
          localAuthorizationId: request.id,
          cloudJobId: context.mapping.cloudJobId,
          idempotencyKey: `provider-settlement:${context.mapping.cloudJobId}`,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: request.settlementJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerRequestSha256: request.providerRequestSha256,
          modelPolicyChecksum: request.modelPolicyChecksum,
          inputTokens: request.inputTokens,
          outputTokens: request.outputTokens,
          totalTokens: request.totalTokens,
          actualMicrousd: request.actualMicrousd,
          providerResultSha256: request.providerResultSha256,
        });
      }
      return settlements;
    },
    async markProviderSettled({ localAuthorizationId, settlement: settlementInput }) {
      const settlement = ProviderExecutionSettlementSchema.parse(settlementInput);
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, context.mapping.cloudJobId))
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        if (
          settlement.jobId !== context.mapping.cloudJobId ||
          settlement.authorizationId !== request.providerAuthorizationId ||
          settlement.authorizationSha256 !== request.providerAuthorizationSha256 ||
          settlement.authorizedJobRowVersion !== request.authorizedJobRowVersion ||
          settlement.settlementJobRowVersion < settlement.authorizedJobRowVersion ||
          settlement.inputTokens !== request.inputTokens ||
          settlement.outputTokens !== request.outputTokens ||
          settlement.totalTokens !== request.totalTokens ||
          settlement.actualMicrousd !== request.actualMicrousd ||
          settlement.providerResultSha256 !== request.providerResultSha256
        ) {
          throw new LocalRelayConflictError("provider_settlement_mismatch");
        }
        const terminalWithoutResult =
          mapping.status === "failed" ||
          request.lastSafeErrorCode === "provider_result_quota_exceeded";
        const transition = resolveProviderSettlementLocalTransition({
          localCancellationRequested:
            mapping.cancellationRequestedAt !== null || mapping.status === "cancelled",
          localLeaseRowVersion: mapping.leaseRowVersion,
          settlementJobRowVersion: settlement.settlementJobRowVersion,
          authoritativeJobState: settlement.authoritativeJobState,
          terminalWithoutResult,
        });
        if (request.status === "settled") return;
        if (request.status !== "settlement_pending") {
          throw new LocalRelayConflictError("provider_settlement_state_conflict");
        }
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            status: "settled",
            settledAt: new Date(settlement.settledAt),
            lastSafeErrorCode: null,
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
        if (transition.state === "cancelled") {
          const observedAt = new Date(settlement.settledAt);
          const canonicalResult = await transaction.query.cloudLocalResults.findFirst({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobMappingId, mapping.id),
              ),
          });
          const deliveryOutboxes = await transaction.query.cloudDeliveryOutbox.findMany({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobMappingId, mapping.id),
              ),
            orderBy: (table, operators) => [operators.asc(table.id)],
          });
          const suppression = buildCancelledCanonicalSuppression({
            result: canonicalResult,
            outboxes: deliveryOutboxes,
            observedAt,
          });
          for (const outbox of suppression.outboxes) {
            await transaction
              .update(cloudDeliveryOutbox)
              .set(outbox.patch)
              .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, outbox.id));
          }
          if (suppression.result) {
            await transaction
              .update(cloudLocalResults)
              .set(suppression.result.patch)
              .where(
                buildCloudLocalResultIdentityPredicate(input.ownerTenantId, suppression.result.id),
              );
          }
          await transaction
            .update(cloudJobMappings)
            .set({
              leaseRowVersion: transition.leaseRowVersion,
              cancellationRequestedAt: mapping.cancellationRequestedAt ?? observedAt,
              status: "cancelled",
              updatedAt: now(),
            })
            .where(buildCloudJobMappingPredicate(input.ownerTenantId, mapping.cloudJobId));
          return;
        }
        const sequence = mapping.lastEventSequence + 1;
        const occurredAt = new Date(settlement.settledAt);
        const quotaExceeded = request.lastSafeErrorCode === "provider_result_quota_exceeded";
        const event = JobEventSchema.parse({
          protocolVersion: "1.0.0",
          jobId: mapping.cloudJobId,
          sequence,
          state: transition.state,
          occurredAt: occurredAt.toISOString(),
          safeCode: terminalWithoutResult
            ? quotaExceeded
              ? "provider_result_quota_exceeded"
              : "provider_response_invalid"
            : "canonical_result_settled",
          safeMessage: terminalWithoutResult
            ? quotaExceeded
              ? "Provider usage settled; the over-quota result was discarded."
              : "Provider usage settled; the invalid response was discarded."
            : "The canonical local result is settled and pending delivery.",
          ...(terminalWithoutResult ? {} : { progressPercent: 95 }),
          retryable: false,
        });
        await transaction.insert(cloudLocalJobProgress).values({
          tenantId: input.ownerTenantId,
          cloudJobMappingId: mapping.id,
          eventSequence: sequence,
          state: event.state,
          safeCode: event.safeCode,
          safeMessage: event.safeMessage,
          progressPercent: event.progressPercent,
          retryable: false,
          occurredAt,
        });
        await transaction.insert(cloudDeliveryOutbox).values({
          tenantId: input.ownerTenantId,
          cloudJobMappingId: mapping.id,
          deliveryIdempotencyKey: `progress:${mapping.cloudJobId}:${sequence}`,
          eventKind: "progress",
          safeProjection: event,
          payloadSha256: sha256Hex(canonicalizeJson(event as JsonValue)),
        });
        await transaction
          .update(cloudJobMappings)
          .set({
            leaseRowVersion: transition.leaseRowVersion,
            lastEventSequence: sequence,
            status: terminalWithoutResult ? "failed" : "result_pending_delivery",
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, context.mapping.cloudJobId));
      });
    },
    async markProviderSettlementRetry({ localAuthorizationId, safeErrorCode, nextAttemptAt }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "settlement_pending",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async pendingProviderUncertainties(limit) {
      const requests = await input.db.query.cloudProviderExecutionAuthorizations.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.eq(table.status, "uncertain"),
            operators.isNull(table.uncertaintyReceiptSha256),
            operators.lte(table.nextAttemptAt, now()),
          ),
        orderBy: (table, operators) => [
          operators.asc(table.nextAttemptAt),
          operators.asc(table.createdAt),
        ],
        limit,
      });
      const incidents = [];
      for (const request of requests) {
        const context = await loadProviderContext(
          input.db,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          !request.providerAuthorizationId ||
          !request.providerAuthorizationSha256 ||
          !request.leaseTokenSha256 ||
          request.authorizedJobRowVersion === null ||
          !request.providerRequestSha256 ||
          !request.uncertaintyReason ||
          !request.uncertaintyEvidenceSha256
        ) {
          throw new LocalRelayConflictError("provider_uncertainty_evidence_incomplete");
        }
        incidents.push({
          localAuthorizationId: request.id,
          cloudJobId: context.mapping.cloudJobId,
          idempotencyKey: `provider-uncertainty:${context.mapping.cloudJobId}`,
          leaseTokenSha256: request.leaseTokenSha256,
          expectedRowVersion: context.mapping.leaseRowVersion,
          authorizedJobRowVersion: request.authorizedJobRowVersion,
          providerAuthorizationId: request.providerAuthorizationId,
          providerAuthorizationSha256: request.providerAuthorizationSha256,
          providerRequestSha256: request.providerRequestSha256,
          uncertaintyReason: request.uncertaintyReason as
            | "network_or_timeout_after_start"
            | "provider_usage_missing"
            | "provider_usage_outside_authorization"
            | "provider_response_lost_after_start"
            | "local_crash_after_provider_response"
            | "canonical_persistence_failed_after_response",
          uncertaintyEvidenceSha256: request.uncertaintyEvidenceSha256,
        });
      }
      return incidents;
    },
    async markProviderUncertaintyRecorded({
      localAuthorizationId,
      operationId,
      uncertainty: uncertaintyInput,
    }) {
      const uncertainty = ProviderExecutionUncertaintySchema.parse(uncertaintyInput);
      const receiptSha256 = sha256Hex(canonicalizeJson(uncertainty));
      await input.db.transaction(async (transaction) => {
        const [request] = await transaction
          .select()
          .from(cloudProviderExecutionAuthorizations)
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          )
          .limit(1)
          .for("update");
        if (!request) throw new LocalRelayConflictError("provider_authorization_request_missing");
        const context = await loadProviderContext(
          transaction,
          input.ownerTenantId,
          request.cloudJobMappingId,
        );
        if (
          uncertainty.authorizationId !== request.providerAuthorizationId ||
          uncertainty.jobId !== context.mapping.cloudJobId ||
          uncertainty.incidentId !== operationId ||
          uncertainty.uncertaintyReason !== request.uncertaintyReason ||
          uncertainty.uncertaintyEvidenceSha256 !== request.uncertaintyEvidenceSha256
        ) {
          throw new LocalRelayConflictError("provider_uncertainty_receipt_mismatch");
        }
        if (request.uncertaintyReceiptSha256) {
          if (
            request.uncertaintyOperationId !== operationId ||
            request.uncertaintyReceiptSha256 !== receiptSha256
          ) {
            throw new LocalRelayConflictError("provider_uncertainty_idempotency_conflict");
          }
          return;
        }
        if (request.status !== "uncertain") {
          throw new LocalRelayConflictError("provider_uncertainty_state_conflict");
        }
        await transaction
          .update(cloudProviderExecutionAuthorizations)
          .set({
            uncertaintyOperationId: operationId,
            uncertaintyReceiptSha256: receiptSha256,
            uncertaintyRecordedAt: new Date(uncertainty.recordedAt),
            lastSafeErrorCode: "provider_execution_uncertain",
            rowVersion: request.rowVersion + 1,
            updatedAt: now(),
          })
          .where(
            buildProviderAuthorizationIdentityPredicate(input.ownerTenantId, localAuthorizationId),
          );
        await transaction
          .update(cloudJobMappings)
          .set({
            leaseRowVersion: uncertainty.jobRowVersion,
            status: "failed",
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, context.mapping.cloudJobId));
      });
    },
    async markProviderUncertaintyRetry({ localAuthorizationId, safeErrorCode, nextAttemptAt }) {
      await markProviderRetry({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        localAuthorizationId,
        expectedStatus: "uncertain",
        safeErrorCode,
        nextAttemptAt,
        now,
      });
    },
    async controlSnapshotCursor() {
      const settings = await input.db.query.cloudExtensionSettings.findFirst({
        where: (table, operators) => operators.eq(table.tenantId, input.ownerTenantId),
      });
      return settings?.controlSnapshotCursor ?? undefined;
    },
    async storeControlSnapshot(snapshotInput) {
      const snapshot = ControlSnapshotProjectionSchema.parse(snapshotInput);
      return input.db.transaction(async (transaction) => {
        const observedAt = now();
        const [settings] = await transaction
          .select()
          .from(cloudExtensionSettings)
          .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId))
          .limit(1)
          .for("update");
        if (!settings) throw new LocalRelayConflictError("cloud_extension_settings_missing");
        const previous = ControlSnapshotProjectionSchema.safeParse(settings.controlSnapshot);
        const advance = validateControlSnapshotAdvance({
          ...(settings.controlSnapshotCursor
            ? { currentCursor: settings.controlSnapshotCursor }
            : {}),
          ...(settings.controlSnapshotSha256
            ? { currentChecksum: settings.controlSnapshotSha256 }
            : {}),
          ...(previous.success ? { currentGeneratedAt: previous.data.generatedAt } : {}),
          incomingCursor: snapshot.nextCursor,
          incomingChecksum: snapshot.snapshotChecksum,
          incomingGeneratedAt: snapshot.generatedAt,
        });
        if (advance === "replay") return [];
        await applyBaseControlSnapshot({
          transaction,
          ownerTenantId: input.ownerTenantId,
          snapshot,
          observedAt,
        });
        await transaction
          .update(cloudExtensionSettings)
          .set({
            controlSnapshot: snapshot,
            controlSnapshotSha256: snapshot.snapshotChecksum,
            controlSnapshotCursor: snapshot.nextCursor,
            controlSnapshotFetchedAt: observedAt,
            updatedAt: observedAt,
          })
          .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
        const cancellations: LocalQueueCancellation[] = [];
        for (const job of snapshot.jobs) {
          if (
            ![
              "cancel_requested",
              "cancelled",
              "failed_terminal",
              "expired",
              "quarantined",
              "suspended",
              "deleting",
              "deleted",
            ].includes(job.state)
          ) {
            continue;
          }
          const mapping = await transaction.query.cloudJobMappings.findFirst({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobId, job.id),
              ),
          });
          if (!mapping || mapping.deletedAt) continue;
          await transaction
            .update(cloudJobMappings)
            .set({
              cancellationRequestedAt: mapping.cancellationRequestedAt ?? observedAt,
              leaseRowVersion: Math.max(mapping.leaseRowVersion, job.rowVersion),
              updatedAt: observedAt,
            })
            .where(buildCloudJobMappingPredicate(input.ownerTenantId, job.id));
          if (mapping.queueJobId && mapping.localRunId) {
            const member = await transaction.query.cloudMemberMappings.findFirst({
              where: (table, operators) =>
                operators.and(
                  operators.eq(table.tenantId, input.ownerTenantId),
                  operators.eq(table.id, mapping.cloudMemberMappingId),
                ),
            });
            if (!member) continue;
            cancellations.push({
              cloudJobId: mapping.cloudJobId,
              memberTenantId: member.memberTenantId,
              localRunId: mapping.localRunId,
              queueJobId: mapping.queueJobId,
            });
          }
        }
        return cancellations;
      });
    },
    async recordCanonicalResult(resultInput) {
      const projection = SafeResultProjectionSchema.parse(resultInput.safeProjection);
      if (
        projection.jobId !== resultInput.cloudJobId ||
        projection.resultSha256 !== resultInput.resultSha256 ||
        projection.resultBytes !== resultInput.resultBytes
      ) {
        throw new LocalRelayConflictError("canonical_result_projection_mismatch");
      }
      assertSha256(resultInput.resultSha256, "result checksum");
      assertSha256(resultInput.provenanceSha256, "provenance checksum");
      const projectionSha256 = sha256Hex(canonicalizeJson(projection as JsonValue));
      return input.db.transaction(async (transaction) => {
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, resultInput.cloudJobId))
          .limit(1)
          .for("update");
        if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
        if (!mapping.acceptanceEvidenceSha256 || !mapping.queueJobId) {
          throw new LocalRelayConflictError("local_acceptance_evidence_missing");
        }
        const existing = await transaction.query.cloudLocalResults.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudJobMappingId, mapping.id),
              operators.isNull(table.deletedAt),
            ),
        });
        if (existing) {
          if (
            existing.resultSha256 !== resultInput.resultSha256 ||
            existing.provenanceSha256 !== resultInput.provenanceSha256 ||
            existing.resultBytes !== resultInput.resultBytes ||
            existing.projectionSha256 !== projectionSha256 ||
            existing.acceptanceEvidenceSha256 !== mapping.acceptanceEvidenceSha256 ||
            existing.resultStorageLocator !== resultInput.resultStorageLocator ||
            existing.provenanceStorageLocator !== resultInput.provenanceStorageLocator ||
            existing.providerAuthorizationId !== resultInput.providerAuthorizationId ||
            existing.providerAuthorizationSha256 !== resultInput.providerAuthorizationSha256 ||
            existing.providerRequestIdSha256 !== (resultInput.providerRequestIdSha256 ?? null) ||
            existing.providerModel !== resultInput.providerModel ||
            existing.providerInputTokens !== resultInput.providerInputTokens ||
            existing.providerOutputTokens !== resultInput.providerOutputTokens ||
            existing.providerTotalTokens !== resultInput.providerTotalTokens ||
            existing.providerCostMicrousd !== resultInput.providerCostMicrousd
          ) {
            throw new LocalRelayConflictError("canonical_result_idempotency_conflict");
          }
          const existingOutbox = await transaction.query.cloudDeliveryOutbox.findFirst({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudLocalResultId, existing.id),
              ),
          });
          if (!existingOutbox) throw new LocalRelayConflictError("canonical_result_outbox_missing");
          return { deliveryId: existingOutbox.id, resultId: existing.id, duplicate: true };
        }
        const claimMemberId = mapping.claimEnvelope.internalMemberId;
        if (typeof claimMemberId !== "string") {
          throw new LocalRelayConflictError("claim_member_identity_missing");
        }
        const deliveryEvidence = DeliveryEvidenceSchema.parse({
          evidenceVersion: "agng-delivery-v1",
          protocolVersion: "1.0.0",
          evidenceId: projection.deliveryId,
          deliveryId: projection.deliveryId,
          outboxId: projection.deliveryId,
          attempt: 1,
          jobId: mapping.cloudJobId,
          internalMemberId: claimMemberId,
          deviceId: input.deviceId,
          keyVersion: input.keyVersion,
          leaseTokenSha256: mapping.leaseTokenSha256,
          acceptanceEvidenceSha256: mapping.acceptanceEvidenceSha256,
          canonicalLocalResultSha256: resultInput.resultSha256,
          safeProjectionSha256: projectionSha256,
          provenanceSha256: resultInput.provenanceSha256,
          createdAt: now().toISOString(),
        });
        const deliveryEvidenceSha256 = sha256Hex(canonicalizeJson(deliveryEvidence));
        const [created] = await transaction
          .insert(cloudLocalResults)
          .values({
            tenantId: input.ownerTenantId,
            cloudJobMappingId: mapping.id,
            ...(resultInput.localArtifactId
              ? { localArtifactId: resultInput.localArtifactId }
              : {}),
            resultSha256: resultInput.resultSha256,
            provenanceSha256: resultInput.provenanceSha256,
            acceptanceEvidenceSha256: mapping.acceptanceEvidenceSha256,
            deliveryEvidenceSha256,
            resultBytes: resultInput.resultBytes,
            resultStorageLocator: resultInput.resultStorageLocator,
            provenanceStorageLocator: resultInput.provenanceStorageLocator,
            providerAuthorizationId: resultInput.providerAuthorizationId,
            providerAuthorizationSha256: resultInput.providerAuthorizationSha256,
            ...(resultInput.providerRequestIdSha256
              ? { providerRequestIdSha256: resultInput.providerRequestIdSha256 }
              : {}),
            providerModel: resultInput.providerModel,
            providerInputTokens: resultInput.providerInputTokens,
            providerOutputTokens: resultInput.providerOutputTokens,
            providerTotalTokens: resultInput.providerTotalTokens,
            providerCostMicrousd: resultInput.providerCostMicrousd,
            safeProjection: projection,
            projectionSha256,
          })
          .returning();
        if (!created) throw new LocalRelayConflictError("canonical_result_persistence_failed");
        await transaction.insert(cloudDeliveryOutbox).values({
          id: projection.deliveryId,
          tenantId: input.ownerTenantId,
          cloudJobMappingId: mapping.id,
          cloudLocalResultId: created.id,
          deliveryIdempotencyKey: `result:${mapping.cloudJobId}`,
          eventKind: "result",
          safeProjection: projection,
          payloadSha256: projectionSha256,
        });
        await transaction
          .update(cloudJobMappings)
          .set({ status: "result_pending_delivery", completedAt: now(), updatedAt: now() })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, mapping.cloudJobId));
        return { deliveryId: projection.deliveryId, resultId: created.id, duplicate: false };
      });
    },
    async pendingOwnerControlCommands(limit) {
      const rows = await input.db
        .select()
        .from(cloudAdminCommands)
        .where(buildDueCloudCommandPredicate(input.ownerTenantId, now()))
        .orderBy(cloudAdminCommands.nextAttemptAt, cloudAdminCommands.createdAt)
        .limit(limit);
      return rows.map((row) => {
        const parsed = OwnerControlCommandSchema.safeParse(row.commandPayload);
        if (!parsed.success || parsed.data.commandId !== row.id) {
          throw new LocalRelayConflictError("owner_command_payload_invalid");
        }
        assertOwnerCommandDefinitionIntegrity(parsed.data);
        return parsed.data;
      });
    },
    async persistOwnerMemberExport({ command, retrieval }) {
      return persistOwnerMemberExport({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        directory: input.ownerExportDirectory,
        command,
        retrieval,
        now: now(),
      });
    },
    async cleanupCancelledCanonicalResults(limit) {
      const candidates = await input.db.query.cloudLocalResults.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.isNotNull(table.deletedAt),
          ),
        orderBy: (table, operators) => [operators.asc(table.deletedAt), operators.asc(table.id)],
        limit,
      });
      let removedFiles = 0;
      let removedRows = 0;
      for (const candidate of candidates) {
        const mapping = await input.db.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, candidate.cloudJobMappingId),
            ),
        });
        if (!mapping || mapping.status !== "cancelled" || !mapping.cancellationRequestedAt) {
          throw new LocalRelayConflictError("cancelled_canonical_tombstone_invalid");
        }
        const member = await input.db.query.cloudMemberMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, mapping.cloudMemberMappingId),
            ),
        });
        if (!member) throw new LocalRelayConflictError("cloud_member_mapping_missing");
        const cleanup = await reconcileCancelledCanonicalResultCleanup({
          storage: privateStorage,
          memberTenantId: member.memberTenantId,
          cloudJobId: mapping.cloudJobId,
          resultSha256: candidate.resultSha256,
          provenanceSha256: candidate.provenanceSha256,
          resultStorageLocator: candidate.resultStorageLocator,
          provenanceStorageLocator: candidate.provenanceStorageLocator,
          finalizeTombstone: () =>
            input.db.transaction(async (transaction) => {
              const [current] = await transaction
                .select()
                .from(cloudLocalResults)
                .where(buildCloudLocalResultIdentityPredicate(input.ownerTenantId, candidate.id))
                .limit(1)
                .for("update");
              if (!current) return 0;
              if (!current.deletedAt) {
                throw new LocalRelayConflictError("cancelled_canonical_tombstone_reversed");
              }
              const outboxes = await transaction.query.cloudDeliveryOutbox.findMany({
                where: (table, operators) =>
                  operators.and(
                    operators.eq(table.tenantId, input.ownerTenantId),
                    operators.eq(table.cloudJobMappingId, mapping.id),
                    operators.eq(table.status, "deleted"),
                  ),
              });
              for (const outbox of outboxes) {
                await transaction
                  .delete(cloudDeliveryOutbox)
                  .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, outbox.id));
              }
              const [deleted] = await transaction
                .delete(cloudLocalResults)
                .where(buildCloudLocalResultIdentityPredicate(input.ownerTenantId, current.id))
                .returning({ id: cloudLocalResults.id });
              return deleted ? 1 : 0;
            }),
        });
        removedFiles += cleanup.removedFiles;
        removedRows += cleanup.removedRows;
      }
      return { removedFiles, removedRows };
    },
    async cleanupOwnerMemberExports(observedAt, limit) {
      return cleanupOwnerMemberExports({
        db: input.db,
        ownerTenantId: input.ownerTenantId,
        directory: input.ownerExportDirectory,
        observedAt,
        limit,
      });
    },
    async markOwnerControlCommand({
      commandId,
      outcome,
      safeCode,
      rowVersion,
      safeResult: ownerActionResult,
    }) {
      await input.db.transaction(async (transaction) => {
        const [command] = await transaction
          .select()
          .from(cloudAdminCommands)
          .where(buildCloudCommandIdentityPredicate(input.ownerTenantId, commandId))
          .limit(1)
          .for("update");
        if (!command) throw new LocalRelayConflictError("owner_command_missing");
        const parsedCommand = OwnerControlCommandSchema.parse(command.commandPayload);
        if (command.status === "acknowledged") {
          if (
            command.safeResult.outcome !== outcome ||
            command.safeResult.safeCode !== safeError(safeCode) ||
            (rowVersion !== undefined && command.safeResult.rowVersion !== rowVersion) ||
            (ownerActionResult !== undefined &&
              (command.safeResult.ownerActionResult === undefined ||
                canonicalizeJson(command.safeResult.ownerActionResult as JsonValue) !==
                  canonicalizeJson(ownerActionResult)))
          ) {
            throw new LocalRelayConflictError("owner_command_receipt_conflict");
          }
          return;
        }
        const reconciledAt = now();
        if (outcome !== "rejected" && rowVersion !== undefined) {
          await applyAuthoritativeOwnerCommandResult({
            transaction,
            ownerTenantId: input.ownerTenantId,
            command: parsedCommand,
            rowVersion,
            reconciledAt,
          });
        }
        await transaction
          .update(cloudAdminCommands)
          .set({
            status: outcome === "rejected" ? "failed" : "acknowledged",
            safeResult: {
              ...command.safeResult,
              outcome,
              safeCode: safeError(safeCode),
              ...(rowVersion === undefined ? {} : { rowVersion }),
              ...(ownerActionResult === undefined ? {} : { ownerActionResult }),
            },
            acknowledgedAt: reconciledAt,
            lastSafeErrorCode: outcome === "rejected" ? safeError(safeCode) : null,
            attemptCount: Math.min(command.attemptCount + 1, 20),
            rowVersion: command.rowVersion + 1,
            updatedAt: reconciledAt,
          })
          .where(buildCloudCommandIdentityPredicate(input.ownerTenantId, commandId));
        if (outcome === "rejected") {
          const settings = await transaction.query.cloudExtensionSettings.findFirst({
            where: (table, operators) => operators.eq(table.tenantId, input.ownerTenantId),
          });
          const snapshot = ControlSnapshotProjectionSchema.safeParse(settings?.controlSnapshot);
          if (snapshot.success) {
            // The command is now terminal, so pending safety fences no longer suppress this target.
            // Reapplying the last checksummed snapshot restores the exact authoritative state even
            // when the corresponding change-feed page will never be emitted again.
            await applyBaseControlSnapshot({
              transaction,
              ownerTenantId: input.ownerTenantId,
              snapshot: snapshot.data,
              observedAt: reconciledAt,
            });
          }
        }
        await transaction
          .update(cloudExtensionSettings)
          .set({ lastCommandReconciledAt: reconciledAt, updatedAt: reconciledAt })
          .where(buildCloudExtensionSettingsPredicate(input.ownerTenantId));
        await transaction.insert(auditEvents).values({
          tenantId: input.ownerTenantId,
          actorUserId: command.actorUserId,
          action: "cloud_control.command_reconciled",
          resourceType: command.targetType,
          resourceId: command.targetId ?? command.id,
          requestId: command.idempotencyKey,
          details: {
            commandKind: parsedCommand.commandKind,
            commandSha256: parsedCommand.commandSha256,
            outcome,
            safeCode: safeError(safeCode),
            ...(rowVersion === undefined ? {} : { authoritativeRowVersion: rowVersion }),
          },
        });
      });
    },
    async pendingLeaseRenewals(limit, renewBefore) {
      const mappings = await input.db.query.cloudJobMappings.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.isNull(table.cancellationRequestedAt),
            operators.isNull(table.deletedAt),
            operators.gt(table.leaseExpiresAt, now()),
            operators.lte(table.leaseExpiresAt, renewBefore),
            operators.inArray(table.status, [
              "accepted_local",
              "queued_local",
              "running_local",
              "result_pending_delivery",
            ]),
          ),
        orderBy: (table, operators) => [operators.asc(table.leaseExpiresAt)],
        limit,
      });
      return mappings.map((mapping) => ({
        cloudJobId: mapping.cloudJobId,
        leaseTokenSha256: mapping.leaseTokenSha256,
        rowVersion: mapping.leaseRowVersion,
        expiresAt: mapping.leaseExpiresAt,
      }));
    },
    async markOwnerControlCommandRetry({ commandId, safeErrorCode, nextAttemptAt }) {
      await input.db.transaction(async (transaction) => {
        const [command] = await transaction
          .select()
          .from(cloudAdminCommands)
          .where(buildCloudCommandIdentityPredicate(input.ownerTenantId, commandId))
          .limit(1)
          .for("update");
        if (!command || ["acknowledged", "failed", "cancelled"].includes(command.status)) return;
        const parsed = OwnerControlCommandSchema.safeParse(command.commandPayload);
        const retryUntilAuthoritative =
          parsed.success &&
          parsed.data.commandId === command.id &&
          parsed.data.commandKind === "resolve_provider_uncertainty" &&
          command.commandKind === "resolve_provider_uncertainty";
        const transition = resolveOwnerCommandRetryTransition({
          attemptCount: command.attemptCount,
          retryUntilAuthoritative,
        });
        await transaction
          .update(cloudAdminCommands)
          .set({
            status: transition.status,
            attemptCount: transition.attemptCount,
            nextAttemptAt,
            sentAt: command.sentAt ?? now(),
            lastSafeErrorCode: safeError(safeErrorCode),
            rowVersion: command.rowVersion + 1,
            updatedAt: now(),
          })
          .where(buildCloudCommandIdentityPredicate(input.ownerTenantId, commandId));
      });
    },
    async prepareMailboxCancellation(commandInput) {
      const command = LocalMailboxOwnerCommandSchema.parse(commandInput);
      if (command.commandKind !== "cancel_local_job") {
        throw new LocalRelayConflictError("mailbox_cancellation_command_invalid");
      }
      return input.db.transaction(async (transaction) => {
        const receipt = await transaction.query.cloudMailboxCommandReceipts.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.commandId, command.commandId),
            ),
        });
        if (receipt) {
          if (receipt.commandSha256 !== command.commandSha256) {
            throw new LocalRelayConflictError("mailbox_command_hash_conflict");
          }
          return undefined;
        }
        if (Date.parse(command.expiresAt) <= now().getTime()) return undefined;
        const [mapping] = await transaction
          .select()
          .from(cloudJobMappings)
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, command.jobId))
          .limit(1)
          .for("update");
        if (!mapping) return undefined;
        await transaction
          .update(cloudJobMappings)
          .set({
            cancellationRequestedAt: mapping.cancellationRequestedAt ?? now(),
            leaseRowVersion: Math.max(mapping.leaseRowVersion, command.expectedJobRowVersion),
            status: "cancelled",
            updatedAt: now(),
          })
          .where(buildCloudJobMappingPredicate(input.ownerTenantId, command.jobId));
        if (!mapping.queueJobId || !mapping.localRunId) return undefined;
        const member = await transaction.query.cloudMemberMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.id, mapping.cloudMemberMappingId),
            ),
        });
        if (!member) return undefined;
        return {
          cloudJobId: mapping.cloudJobId,
          memberTenantId: member.memberTenantId,
          localRunId: mapping.localRunId,
          queueJobId: mapping.queueJobId,
        };
      });
    },
    async applyMailboxOwnerCommand(commandInput) {
      const command = LocalMailboxOwnerCommandSchema.parse(commandInput);
      return input.db.transaction(async (transaction) => {
        const existing = await transaction.query.cloudMailboxCommandReceipts.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.commandId, command.commandId),
            ),
        });
        if (existing) {
          if (existing.commandSha256 !== command.commandSha256) {
            throw new LocalRelayConflictError("mailbox_command_hash_conflict");
          }
          if (!isMailboxCommandOutcome(existing.outcome)) {
            throw new LocalRelayConflictError("mailbox_command_receipt_invalid");
          }
          return {
            // Preserve the exact lost-ack body rather than changing an applied receipt to an
            // idempotent outcome on retry.
            outcome: existing.outcome,
            safeReasonCode: existing.safeReasonCode,
          };
        }

        let outcome: "applied" | "idempotent" | "rejected" = "applied";
        let safeReasonCode = "local_command_reconciled";
        const mapping = await transaction.query.cloudJobMappings.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, input.ownerTenantId),
              operators.eq(table.cloudJobId, command.jobId),
            ),
        });
        if (Date.parse(command.expiresAt) <= now().getTime()) {
          outcome = "rejected";
          safeReasonCode = "mailbox_command_expired";
        } else if (!mapping) {
          outcome = "rejected";
          safeReasonCode = "cloud_job_mapping_missing";
        } else if (command.commandKind === "cancel_local_job") {
          if (!mapping.cancellationRequestedAt) {
            outcome = "rejected";
            safeReasonCode = "local_cancellation_fence_missing";
          } else {
            safeReasonCode = "local_cancellation_fenced";
          }
        } else if (command.commandKind === "retry_canonical_delivery") {
          const outboxes = await transaction.query.cloudDeliveryOutbox.findMany({
            where: (table, operators) =>
              operators.and(
                operators.eq(table.tenantId, input.ownerTenantId),
                operators.eq(table.cloudJobMappingId, mapping.id),
                operators.inArray(table.status, ["pending", "retryable", "failed_terminal"]),
                operators.isNull(table.deliveredAt),
              ),
          });
          if (outboxes.length === 0) {
            outcome = "idempotent";
            safeReasonCode = "canonical_delivery_already_reconciled";
          } else {
            for (const outbox of outboxes) {
              await transaction
                .update(cloudDeliveryOutbox)
                .set({
                  status: "retryable",
                  attemptCount: 0,
                  nextAttemptAt: now(),
                  lastSafeErrorCode: null,
                  rowVersion: outbox.rowVersion + 1,
                  updatedAt: now(),
                })
                .where(buildCloudDeliveryIdentityPredicate(input.ownerTenantId, outbox.id));
            }
            safeReasonCode = "canonical_delivery_retry_scheduled";
          }
        } else if (mapping.status === "received" && !mapping.queueJobId) {
          outcome = "rejected";
          safeReasonCode = "local_queue_reconciliation_required";
        }
        const acknowledgementSha256 = sha256Hex(
          canonicalizeJson({
            commandId: command.commandId,
            commandSha256: command.commandSha256,
            outcome,
            safeReasonCode,
          }),
        );
        await transaction.insert(cloudMailboxCommandReceipts).values({
          tenantId: input.ownerTenantId,
          commandId: command.commandId,
          commandKind: command.commandKind,
          commandSha256: command.commandSha256,
          outcome,
          safeReasonCode,
          acknowledgementSha256,
          appliedAt: now(),
        });
        return { outcome, safeReasonCode };
      });
    },
    async applyDeletionCommand(commandInput) {
      const command = PseudonymousLocalDeletionCommandSchema.parse(commandInput);
      if (!input.deletion) {
        throw new LocalRelayConflictError("local_deletion_adapter_unconfigured");
      }
      return input.deletion.delete(command);
    },
  };
}

/**
 * Resolves the local post-settlement transition from the job state locked by the cloud settlement
 * transaction. A locally stale snapshot may not turn a committed cloud cancellation into a
 * terminal failure. Conversely, a non-cancellation row-version gap remains a hard conflict.
 */
export function resolveProviderSettlementLocalTransition(input: {
  localCancellationRequested: boolean;
  localLeaseRowVersion: number;
  settlementJobRowVersion: number;
  authoritativeJobState: ProviderExecutionSettlement["authoritativeJobState"];
  terminalWithoutResult: boolean;
}): {
  state: "cancelled" | "failed_terminal" | "result_pending_delivery";
  leaseRowVersion: number;
} {
  const authoritativeCancellation =
    input.authoritativeJobState === "cancel_requested" ||
    input.authoritativeJobState === "cancelled";
  const cancellationWon = input.localCancellationRequested || authoritativeCancellation;
  if (!cancellationWon && input.localLeaseRowVersion !== input.settlementJobRowVersion) {
    throw new LocalRelayConflictError("provider_settlement_job_version_mismatch");
  }
  if (cancellationWon) {
    return {
      state: "cancelled",
      leaseRowVersion: Math.max(input.localLeaseRowVersion, input.settlementJobRowVersion),
    };
  }
  return {
    state: input.terminalWithoutResult ? "failed_terminal" : "result_pending_delivery",
    leaseRowVersion: input.settlementJobRowVersion,
  };
}

/**
 * Persists the exact cloud start receipt and, when the local final gate closed while the start
 * request was in flight, turns that receipt into the durable pre-call abort outbox. A committed
 * cloud start can never be represented as merely `uncertain`: the cloud reservation is released
 * only by the signed abort protocol using this exact evidence hash.
 */
export function buildProviderStartPersistencePatch(input: {
  locallyEligible: boolean;
  localAuthorizationId: string;
  providerAuthorizationId: string | null;
  providerAuthorizationSha256: string | null;
  cloudJobId: string;
  authorizedJobRowVersion: number | null;
  providerRequestSha256: string | null;
  providerStartOperationId: string;
  providerStartReceiptSha256: string;
  cloudStartedAt: string;
  rowVersion: number;
  at: Date;
}): {
  status: "start_authorized" | "abort_requested";
  providerStartOperationId: string;
  providerStartReceiptSha256: string;
  cloudStartedAt: Date;
  abortEvidenceSha256: string | null;
  nextAttemptAt: Date;
  attemptCount: number;
  lastSafeErrorCode: string | null;
  rowVersion: number;
  updatedAt: Date;
} {
  const common = {
    providerStartOperationId: input.providerStartOperationId,
    providerStartReceiptSha256: input.providerStartReceiptSha256,
    cloudStartedAt: new Date(input.cloudStartedAt),
    nextAttemptAt: input.at,
    attemptCount: 0,
    rowVersion: input.rowVersion + 1,
    updatedAt: input.at,
  };
  if (input.locallyEligible) {
    return {
      ...common,
      status: "start_authorized",
      abortEvidenceSha256: null,
      lastSafeErrorCode: null,
    };
  }
  if (
    !input.providerAuthorizationId ||
    !input.providerAuthorizationSha256 ||
    input.authorizedJobRowVersion === null ||
    !input.providerRequestSha256
  ) {
    throw new LocalRelayConflictError("provider_start_abort_evidence_incomplete");
  }
  const abortEvidenceSha256 = sha256Hex(
    canonicalizeJson({
      evidenceVersion: "agng-local-provider-abort-evidence-v1",
      localAuthorizationId: input.localAuthorizationId,
      providerAuthorizationId: input.providerAuthorizationId,
      providerAuthorizationSha256: input.providerAuthorizationSha256,
      cloudJobId: input.cloudJobId,
      authorizedJobRowVersion: input.authorizedJobRowVersion,
      providerRequestSha256: input.providerRequestSha256,
      providerStartOperationId: input.providerStartOperationId,
      providerStartReceiptSha256: input.providerStartReceiptSha256,
      cloudStartedAt: input.cloudStartedAt,
      localProviderCallStarted: false,
      reason: "local_final_recheck_failed_before_provider_call",
    }),
  );
  return {
    ...common,
    status: "abort_requested",
    abortEvidenceSha256,
    lastSafeErrorCode: "provider_call_blocked_after_cloud_start",
  };
}

function isMailboxCommandOutcome(value: string): value is "applied" | "idempotent" | "rejected" {
  return value === "applied" || value === "idempotent" || value === "rejected";
}

function assertAuthoritativeRowVersion(
  localRowVersion: number,
  expectedRowVersion: number,
  authoritativeRowVersion: number,
): void {
  if (
    !Number.isSafeInteger(expectedRowVersion) ||
    expectedRowVersion < 0 ||
    !Number.isSafeInteger(authoritativeRowVersion) ||
    authoritativeRowVersion < expectedRowVersion ||
    (localRowVersion !== expectedRowVersion && localRowVersion !== authoritativeRowVersion)
  ) {
    throw new LocalRelayConflictError("authoritative_job_version_conflict");
  }
}

type RelayTransaction = Parameters<Parameters<Database["transaction"]>[0]>[0];

type RelayQueryable = Pick<Database, "query">;

interface ProviderContext {
  mapping: typeof cloudJobMappings.$inferSelect;
  member: typeof cloudMemberMappings.$inferSelect;
  profile: typeof cloudProcessingProfiles.$inferSelect;
  sourceRelease?: typeof cloudSourceReleases.$inferSelect;
  settings: typeof cloudExtensionSettings.$inferSelect;
  claim: ReturnType<(typeof ImmutableClaimedJobPayloadSchema)["parse"]>;
  canonicalResultExists: boolean;
}

async function loadProviderContext(
  db: RelayQueryable,
  ownerTenantId: string,
  cloudJobMappingId: string,
): Promise<ProviderContext> {
  const mapping = await db.query.cloudJobMappings.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, ownerTenantId),
        operators.eq(table.id, cloudJobMappingId),
      ),
  });
  if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
  const claim = ImmutableClaimedJobPayloadSchema.parse(mapping.claimEnvelope);
  const [member, profile, settings, canonicalResult] = await Promise.all([
    db.query.cloudMemberMappings.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.id, mapping.cloudMemberMappingId),
        ),
    }),
    db.query.cloudProcessingProfiles.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.id, mapping.processingProfileId!),
        ),
    }),
    db.query.cloudExtensionSettings.findFirst({
      where: (table, operators) => operators.eq(table.tenantId, ownerTenantId),
    }),
    db.query.cloudLocalResults.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudJobMappingId, mapping.id),
          operators.isNull(table.deletedAt),
        ),
    }),
  ]);
  if (!member) throw new LocalRelayConflictError("cloud_member_mapping_missing");
  if (!profile || !mapping.processingProfileId) {
    throw new LocalRelayConflictError("processing_profile_missing");
  }
  if (!settings) throw new LocalRelayConflictError("cloud_extension_settings_missing");
  const sourceRelease = mapping.sourceReleaseId
    ? await db.query.cloudSourceReleases.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.id, mapping.sourceReleaseId!),
          ),
      })
    : undefined;
  return {
    mapping,
    member,
    profile,
    ...(sourceRelease ? { sourceRelease } : {}),
    settings,
    claim,
    canonicalResultExists: canonicalResult !== undefined,
  };
}

function assertProviderRequestEligible(
  request: typeof cloudProviderExecutionAuthorizations.$inferSelect,
  context: ProviderContext,
  at: Date,
): void {
  const { mapping, member, profile, settings, claim, sourceRelease } = context;
  if (
    request.memberTenantId !== member.memberTenantId ||
    request.claimEnvelopeSha256 !== mapping.claimEnvelopeSha256 ||
    claim.internalMemberId !== member.cloudMemberId ||
    claim.canonicalRequestSha256 !== mapping.requestSha256
  ) {
    throw new LocalRelayConflictError("provider_authorization_identity_mismatch");
  }
  if (
    !settings.extensionEnabled ||
    !settings.bridgeEnabled ||
    settings.providerSpendPaused ||
    member.accountStatus !== "active" ||
    member.deletedAt ||
    mapping.cancellationRequestedAt ||
    ["cancelled", "failed", "deleting", "deleted", "completed"].includes(mapping.status) ||
    Date.parse(mapping.leaseExpiresAt.toISOString()) <= at.getTime() ||
    context.canonicalResultExists
  ) {
    throw new LocalRelayConflictError("provider_execution_not_authorized_locally");
  }
  if (
    profile.status !== "active" ||
    profile.publicProfileId !== claim.frozenProfile.profileId ||
    profile.version !== claim.frozenProfile.profileVersion ||
    profile.profileSha256 !== claim.frozenProfile.profileChecksum ||
    !profile.semanticProviderAllowed ||
    profile.modelPolicyId !== request.modelPolicyId ||
    profile.modelPolicyChecksum !== request.modelPolicyChecksum ||
    profile.maxInputTokens !== request.maximumInputTokens ||
    profile.maxOutputTokens !== request.maximumOutputTokens ||
    profile.providerAllowanceMicrousd < request.maximumMicrousd ||
    member.providerAllowanceMicrousd < request.maximumMicrousd
  ) {
    throw new LocalRelayConflictError("provider_profile_or_allowance_mismatch");
  }
  const localKind = claim.requestKind === "source_bounded_question" ? "chat" : "artifact";
  if (!profile.allowedRequestKinds.includes(localKind)) {
    throw new LocalRelayConflictError("provider_request_kind_not_allowed");
  }
  if (
    claim.requestKind === "artifact_generation" &&
    (!claim.artifactType || !profile.allowedArtifactKinds.includes(claim.artifactType))
  ) {
    throw new LocalRelayConflictError("provider_artifact_kind_not_allowed");
  }
  const memberUploadsAllowed =
    profile.sourceScope === "member_uploads_only" ||
    profile.sourceScope === "member_uploads_and_published_corpus";
  const ownerCorpusAllowed =
    profile.ownerCorpusAllowed &&
    (profile.sourceScope === "published_corpus_only" ||
      profile.sourceScope === "member_uploads_and_published_corpus");
  if (
    (claim.sourceScope === "member_uploads" && !memberUploadsAllowed) ||
    (claim.sourceScope === "published_corpus" && !ownerCorpusAllowed) ||
    (claim.sourceScope === "published_corpus_and_member_uploads" &&
      (!memberUploadsAllowed || !ownerCorpusAllowed))
  ) {
    throw new LocalRelayConflictError("provider_source_scope_mismatch");
  }
  if (claim.sourceScope !== "member_uploads") {
    if (
      !sourceRelease ||
      sourceRelease.status !== "active" ||
      sourceRelease.publicReleaseId !== claim.frozenProfile.releaseId ||
      sourceRelease.version !== claim.frozenProfile.releaseVersion ||
      sourceRelease.bindingSha256 !== claim.frozenProfile.releaseChecksum
    ) {
      throw new LocalRelayConflictError("provider_source_release_mismatch");
    }
  }
}

function assertProviderAuthorizationMatches(
  request: typeof cloudProviderExecutionAuthorizations.$inferSelect,
  context: ProviderContext,
  authorization: ReturnType<(typeof ProviderExecutionAuthorizationSchema)["parse"]>,
  deviceId: string,
  at: Date,
): void {
  assertProviderRequestEligible(request, context, at);
  if (
    authorization.deviceId !== deviceId ||
    authorization.jobId !== context.mapping.cloudJobId ||
    authorization.internalMemberId !== context.member.cloudMemberId ||
    authorization.leaseTokenSha256 !== context.mapping.leaseTokenSha256 ||
    authorization.authorizedJobRowVersion !== context.mapping.leaseRowVersion ||
    authorization.claimEnvelopeSha256 !== request.claimEnvelopeSha256 ||
    authorization.requestKind !== context.claim.requestKind ||
    authorization.modelPolicy.id !== request.modelPolicyId ||
    authorization.modelPolicy.checksum !== request.modelPolicyChecksum ||
    authorization.maximumInputTokens !== request.maximumInputTokens ||
    authorization.maximumOutputTokens !== request.maximumOutputTokens ||
    authorization.maximumTotalTokens !== request.maximumTotalTokens ||
    authorization.maximumMicrousd !== request.maximumMicrousd ||
    canonicalizeJson(authorization.frozenProfile as JsonValue) !==
      canonicalizeJson(context.claim.frozenProfile as JsonValue) ||
    Date.parse(authorization.expiresAt) <= at.getTime() + 2_000 ||
    Date.parse(authorization.expiresAt) > at.getTime() + 125_000
  ) {
    throw new LocalRelayConflictError("provider_authorization_response_mismatch");
  }
}

function providerReleaseEvidenceSha256(
  request: typeof cloudProviderExecutionAuthorizations.$inferSelect,
  context: ProviderContext,
): string {
  if (
    !request.providerAuthorizationId ||
    !request.providerAuthorizationSha256 ||
    request.authorizedJobRowVersion === null ||
    !request.expiresAt
  ) {
    throw new LocalRelayConflictError("provider_release_evidence_incomplete");
  }
  return sha256Hex(
    canonicalizeJson({
      evidenceVersion: "agng-local-provider-release-evidence-v1",
      localAuthorizationId: request.id,
      authorizationGeneration: request.authorizationGeneration,
      providerAuthorizationId: request.providerAuthorizationId,
      providerAuthorizationSha256: request.providerAuthorizationSha256,
      jobId: context.mapping.cloudJobId,
      authorizedJobRowVersion: request.authorizedJobRowVersion,
      providerRequestSha256: request.providerRequestSha256 ?? null,
      expiresAt: request.expiresAt.toISOString(),
      unusedLocally:
        request.providerStartReceiptSha256 === null &&
        request.cloudStartedAt === null &&
        request.startedAt === null,
    }),
  );
}

/**
 * Applies only exact versioned rows from the signed cloud snapshot. Unknown rows remain cloud-only;
 * stale pages never move a local mirror backward. This is the authoritative resume path for
 * member/device/publication state after a restrictive local fence was raised immediately.
 */
async function applyBaseControlSnapshot(input: {
  transaction: RelayTransaction;
  ownerTenantId: string;
  snapshot: ReturnType<(typeof ControlSnapshotProjectionSchema)["parse"]>;
  observedAt: Date;
}): Promise<void> {
  const { transaction, ownerTenantId, snapshot, observedAt } = input;

  await persistSnapshotTombstones({ transaction, ownerTenantId, snapshot, observedAt });
  await applySnapshotTombstones({ transaction, ownerTenantId, snapshot, observedAt });

  const settings = await transaction.query.cloudExtensionSettings.findFirst({
    where: (table, operators) => operators.eq(table.tenantId, ownerTenantId),
  });
  if (settings && settings.authoritativeControlRowVersion <= snapshot.globalControls.rowVersion) {
    const intakeRelaxationFenced =
      snapshot.globalControls.intakeState === "active" &&
      settings.intakePaused &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "extension", ownerTenantId, [
        "set_global_intake",
      ]));
    const providerRelaxationFenced =
      !snapshot.globalControls.providerSpendPaused &&
      settings.providerSpendPaused &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "extension", ownerTenantId, [
        "pause_provider_spend",
      ]));
    await transaction
      .update(cloudExtensionSettings)
      .set({
        ...(intakeRelaxationFenced
          ? {}
          : {
              intakePaused:
                snapshot.globalControls.intakeState !== "active" ||
                ["intake_paused", "exhausted"].includes(snapshot.globalControls.safetyState),
              maintenanceReadOnly:
                snapshot.globalControls.intakeState === "maintenance" ||
                snapshot.globalControls.intakeState === "read_only",
            }),
        ...(providerRelaxationFenced
          ? {}
          : { providerSpendPaused: snapshot.globalControls.providerSpendPaused }),
        authoritativeControlRowVersion: snapshot.globalControls.rowVersion,
        rowVersion: settings.rowVersion + 1,
        updatedAt: observedAt,
      })
      .where(buildCloudExtensionSettingsPredicate(ownerTenantId));
  }

  for (const projected of snapshot.quotaProfiles) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "quota_profile",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    const definition = quotaDefinitionFromSnapshot(projected);
    if (sha256Hex(canonicalQuotaDefinition(definition)) !== projected.definitionChecksum) {
      throw new LocalRelayConflictError("control_snapshot_quota_checksum_conflict");
    }
    const local = await transaction.query.cloudQuotaDefinitions.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.publicQuotaProfileId, projected.id),
          operators.eq(table.version, projected.version),
        ),
    });
    if (local && local.definitionSha256 !== projected.definitionChecksum) {
      throw new LocalRelayConflictError("control_snapshot_quota_checksum_conflict");
    }
    if (local?.rowVersion !== undefined && local.rowVersion > projected.rowVersion) continue;
    if (local) {
      await transaction
        .update(cloudQuotaDefinitions)
        .set({
          code: projected.code,
          definition: definition,
          status: projected.state,
          rowVersion: projected.rowVersion,
          updatedAt: observedAt,
        })
        .where(buildCloudQuotaDefinitionIdentityPredicate(ownerTenantId, local.id));
    } else {
      await transaction.insert(cloudQuotaDefinitions).values({
        tenantId: ownerTenantId,
        publicQuotaProfileId: projected.id,
        version: projected.version,
        code: projected.code,
        definitionSha256: projected.definitionChecksum,
        definition: definition,
        status: projected.state,
        rowVersion: projected.rowVersion,
        createdAt: observedAt,
        updatedAt: observedAt,
      });
    }
  }

  for (const projected of snapshot.members) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "member",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    let local = await transaction.query.cloudMemberMappings.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudMemberId, projected.id),
        ),
    });
    if (!local) {
      // Deleted cloud tombstones never recreate local storage. Every other first sighting receives
      // an isolated random workspace with no auth user, email, Identity subject, or membership.
      if (projected.status === "deleted") continue;
      const memberTenantId = randomUUID();
      if (memberTenantId === ownerTenantId) {
        throw new LocalRelayConflictError("cloud_member_workspace_identity_collision");
      }
      await transaction.insert(workspaces).values({
        id: memberTenantId,
        slug: `cloud-member-${projected.id}`,
        name: `Cloud member ${projected.id.slice(0, 8)}`,
        createdAt: observedAt,
        updatedAt: observedAt,
      });
      const [created] = await transaction
        .insert(cloudMemberMappings)
        .values({
          tenantId: ownerTenantId,
          cloudMemberId: projected.id,
          memberTenantId,
          identitySubjectSha256: localCloudMemberBindingSha256({
            ownerTenantId,
            internalMemberId: projected.id,
          }),
          accountStatus: projected.status,
          providerAllowanceMicrousd: 0,
          providerJobsPerDay: 0,
          providerTokensPerDay: 0,
          rowVersion: projected.rowVersion,
          createdAt: observedAt,
          updatedAt: observedAt,
        })
        .returning();
      if (!created || created.memberTenantId === ownerTenantId) {
        throw new LocalRelayConflictError("cloud_member_workspace_provision_failed");
      }
      local = created;
      await transaction.insert(auditEvents).values({
        tenantId: ownerTenantId,
        action: "cloud_control.member_workspace_provisioned",
        resourceType: "cloud_member_mapping",
        resourceId: created.id,
        details: {
          internalMemberId: projected.id,
          memberBindingSha256: created.identitySubjectSha256,
          rowVersion: projected.rowVersion,
          isolatedWorkspace: true,
          localIdentityCreated: false,
        },
      });
    }
    if (local.rowVersion > projected.rowVersion) continue;
    if (
      projected.status === "active" &&
      local.accountStatus !== "active" &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "member", projected.id, [
        "set_member_status",
        "reject_member",
        "revoke_member",
        "initiate_account_deletion",
      ]))
    ) {
      continue;
    }
    const quotaReferenceComplete =
      projected.quotaProfileId !== undefined &&
      projected.quotaProfileVersion !== undefined &&
      projected.quotaDefinitionChecksum !== undefined;
    if (
      [
        projected.quotaProfileId,
        projected.quotaProfileVersion,
        projected.quotaDefinitionChecksum,
      ].filter((value) => value !== undefined).length !== 0 &&
      !quotaReferenceComplete
    ) {
      throw new LocalRelayConflictError("control_snapshot_member_quota_binding_incomplete");
    }
    const quota = quotaReferenceComplete
      ? await transaction.query.cloudQuotaDefinitions.findFirst({
          where: (table, operators) =>
            operators.and(
              operators.eq(table.tenantId, ownerTenantId),
              operators.eq(table.publicQuotaProfileId, projected.quotaProfileId!),
              operators.eq(table.version, projected.quotaProfileVersion!),
              operators.eq(table.definitionSha256, projected.quotaDefinitionChecksum!),
              operators.eq(table.status, "active"),
            ),
        })
      : undefined;
    const allowance =
      quota && projected.providerAllowance?.enabled
        ? projected.providerAllowance
        : { jobsPerDay: 0, tokensPerDay: 0, budgetMicrousd: 0, enabled: false };
    if (
      quota &&
      projected.providerAllowance?.enabled &&
      (allowance.jobsPerDay > readDefinitionLimit(quota.definition, "maxProviderJobsPerDay") ||
        allowance.tokensPerDay > readDefinitionLimit(quota.definition, "providerTokenLimit") ||
        allowance.budgetMicrousd > readDefinitionLimit(quota.definition, "providerBudgetMicrousd"))
    ) {
      throw new LocalRelayConflictError("control_snapshot_member_allowance_exceeds_quota");
    }
    await transaction
      .update(cloudMemberMappings)
      .set({
        accountStatus: projected.status,
        quotaProfileVersion: quotaReferenceComplete
          ? `${projected.quotaProfileId}:v${projected.quotaProfileVersion}`
          : null,
        quotaProfileId: projected.quotaProfileId ?? null,
        quotaProfileNumber: projected.quotaProfileVersion ?? null,
        quotaDefinitionChecksum: projected.quotaDefinitionChecksum ?? null,
        providerJobsPerDay: projected.status === "active" ? allowance.jobsPerDay : 0,
        providerTokensPerDay: projected.status === "active" ? allowance.tokensPerDay : 0,
        providerAllowanceMicrousd: projected.status === "active" ? allowance.budgetMicrousd : 0,
        ...(projected.status === "suspended" || projected.status === "deletion_pending"
          ? { suspendedAt: local.suspendedAt ?? observedAt }
          : { suspendedAt: null }),
        ...(projected.status === "deleted" ? { deletedAt: local.deletedAt ?? observedAt } : {}),
        rowVersion: projected.rowVersion,
        updatedAt: observedAt,
      })
      .where(buildCloudMemberMappingIdentityPredicate(ownerTenantId, local.id));
  }

  for (const projected of snapshot.uploads) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "upload",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    const pendingRestriction = await hasPendingSafetyFence(
      transaction,
      ownerTenantId,
      "upload",
      projected.id,
      ["quarantine_upload", "delete_upload"],
    );
    if (pendingRestriction && !["quarantined", "deleted"].includes(projected.state)) continue;
    const rows = await transaction.query.cloudImportedUploads.findMany({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudUploadId, projected.id),
        ),
    });
    for (const row of rows) {
      const status =
        projected.state === "quarantined"
          ? "quarantined"
          : projected.state === "deleted"
            ? "deleted"
            : row.importedAt
              ? "imported"
              : "downloaded";
      await transaction
        .update(cloudImportedUploads)
        .set({
          status,
          ...(status === "deleted"
            ? { deletedAt: row.deletedAt ?? new Date(projected.updatedAt) }
            : { deletedAt: null }),
          updatedAt: observedAt,
        })
        .where(buildCloudImportedUploadIdentityPredicate(ownerTenantId, row.id));
    }
  }

  for (const projected of snapshot.jobs) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "job",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    const mapping = await transaction.query.cloudJobMappings.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudJobId, projected.id),
        ),
    });
    if (!mapping || mapping.leaseRowVersion > projected.rowVersion) continue;
    const cancellationState = [
      "cancel_requested",
      "cancelled",
      "failed_terminal",
      "expired",
      "quarantined",
      "suspended",
      "deleting",
      "deleted",
    ].includes(projected.state);
    if (
      !cancellationState &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "job", projected.id, ["cancel_job"]))
    ) {
      continue;
    }
    await transaction
      .update(cloudJobMappings)
      .set({
        cancellationRequestedAt: cancellationState
          ? (mapping.cancellationRequestedAt ?? new Date(projected.updatedAt))
          : null,
        leaseRowVersion: projected.rowVersion,
        updatedAt: observedAt,
      })
      .where(buildCloudJobMappingPredicate(ownerTenantId, projected.id));
  }

  for (const projected of snapshot.devices) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "device",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    const local = await transaction.query.cloudBridgeDevices.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.deviceId, projected.id),
        ),
    });
    if (!local || local.rowVersion > projected.rowVersion) continue;
    if (
      projected.status === "active" &&
      local.status !== "online" &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "device", projected.id, [
        "revoke_device",
        "unpair_device",
        "begin_device_rotation",
        "re_pair_station",
      ]))
    ) {
      continue;
    }
    await transaction
      .update(cloudBridgeDevices)
      .set({
        status:
          projected.status === "active"
            ? "online"
            : projected.status === "rotation_pending"
              ? "paused"
              : projected.status === "enrollment_pending"
                ? "unpaired"
                : "revoked",
        keyVersion: projected.keyVersion,
        ...(projected.status === "revoked" ? { revokedAt: local.revokedAt ?? observedAt } : {}),
        rowVersion: projected.rowVersion,
        updatedAt: observedAt,
      })
      .where(buildCloudBridgeDevicePredicate(ownerTenantId, local.deviceId));
  }

  let ownerUserId: string | undefined;
  for (const projected of snapshot.processingProfiles) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "processing_profile",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    const definition = processingProfileDefinitionFromSnapshot(projected);
    if (sha256Hex(canonicalProcessingProfileDefinition(definition)) !== projected.checksum) {
      throw new LocalRelayConflictError("control_snapshot_profile_checksum_conflict");
    }
    const local = await transaction.query.cloudProcessingProfiles.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.publicProfileId, projected.id),
          operators.eq(table.version, projected.version),
        ),
    });
    if (local && local.profileSha256 !== projected.checksum) {
      throw new LocalRelayConflictError("control_snapshot_profile_checksum_conflict");
    }
    if (local?.rowVersion !== undefined && local.rowVersion > projected.rowVersion) continue;
    if (
      local &&
      projected.state === "published" &&
      local.status === "revoked" &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "processing_profile", projected.id, [
        "revoke_profile",
      ]))
    ) {
      continue;
    }
    const compiled = compileProcessingProfile(projected);
    if (local) {
      await transaction
        .update(cloudProcessingProfiles)
        .set({
          familyId: projected.familyId,
          exactDefinition: definition,
          name: projected.displayName,
          ...compiled,
          status: projected.state === "published" ? "active" : projected.state,
          ...(projected.state === "published"
            ? { effectiveAt: local.effectiveAt ?? new Date(projected.updatedAt), revokedAt: null }
            : {}),
          ...(projected.state === "revoked"
            ? { revokedAt: local.revokedAt ?? new Date(projected.updatedAt) }
            : {}),
          rowVersion: projected.rowVersion,
          updatedAt: observedAt,
        })
        .where(buildCloudProcessingProfileIdentityPredicate(ownerTenantId, local.id));
    } else {
      ownerUserId ??= await loadLocalOwnerUserId(transaction, ownerTenantId);
      await transaction.insert(cloudProcessingProfiles).values({
        tenantId: ownerTenantId,
        publicProfileId: projected.id,
        familyId: projected.familyId,
        version: projected.version,
        profileSha256: projected.checksum,
        exactDefinition: definition,
        name: projected.displayName,
        ...compiled,
        status: projected.state === "published" ? "active" : projected.state,
        ...(projected.state === "published" ? { effectiveAt: new Date(projected.updatedAt) } : {}),
        ...(projected.state === "revoked" ? { revokedAt: new Date(projected.updatedAt) } : {}),
        rowVersion: projected.rowVersion,
        createdByUserId: ownerUserId,
        createdAt: observedAt,
        updatedAt: observedAt,
      });
    }
  }

  for (const projected of snapshot.sourceReleases) {
    if (
      await isControlResourceTombstoned(
        transaction,
        ownerTenantId,
        "source_release",
        projected.id,
        projected.rowVersion,
      )
    )
      continue;
    if (projected.sourceCount !== projected.aliases.length) {
      throw new LocalRelayConflictError("control_snapshot_source_release_count_conflict");
    }
    const definition = sourceReleaseDefinitionFromSnapshot(projected);
    if (sha256Hex(canonicalSourceReleaseDefinition(definition)) !== projected.checksum) {
      throw new LocalRelayConflictError("control_snapshot_source_release_checksum_conflict");
    }
    const local = await transaction.query.cloudSourceReleases.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.publicReleaseId, projected.id),
          operators.eq(table.version, projected.version),
        ),
    });
    if (local && local.bindingSha256 !== projected.checksum) {
      throw new LocalRelayConflictError("control_snapshot_source_release_checksum_conflict");
    }
    if (local?.rowVersion !== undefined && local.rowVersion > projected.rowVersion) continue;
    if (
      local &&
      projected.state === "published" &&
      local.status === "revoked" &&
      (await hasPendingSafetyFence(transaction, ownerTenantId, "source_release", projected.id, [
        "revoke_source_release",
      ]))
    ) {
      continue;
    }
    const exactPatch = {
      familyId: projected.familyId,
      processingProfilePublicId: projected.processingProfileId,
      exactDefinition: definition as unknown as Record<string, unknown>,
      sanitizedSourceAliases: projected.aliases.map((alias) => alias.opaqueAlias),
      // The local mirror has one release-wide ceiling. Use the strictest signed alias ceiling so
      // it can never disclose a longer excerpt than any source in the release authorizes.
      citationExcerptLimit: Math.min(
        ...projected.aliases.map((alias) => alias.citationExcerptLimit),
      ),
    };
    if (local) {
      await transaction
        .update(cloudSourceReleases)
        .set({
          ...exactPatch,
          status: projected.state === "published" ? "active" : projected.state,
          ...(projected.state === "published"
            ? { effectiveAt: local.effectiveAt ?? new Date(projected.updatedAt), revokedAt: null }
            : {}),
          ...(projected.state === "revoked"
            ? { revokedAt: local.revokedAt ?? new Date(projected.updatedAt) }
            : {}),
          rowVersion: projected.rowVersion,
        })
        .where(buildCloudSourceReleaseIdentityPredicate(ownerTenantId, local.id));
    } else {
      ownerUserId ??= await loadLocalOwnerUserId(transaction, ownerTenantId);
      await transaction.insert(cloudSourceReleases).values({
        tenantId: ownerTenantId,
        publicReleaseId: projected.id,
        version: projected.version,
        bindingSha256: projected.checksum,
        ...exactPatch,
        status: projected.state === "published" ? "active" : projected.state,
        ...(projected.state === "published" ? { effectiveAt: new Date(projected.updatedAt) } : {}),
        ...(projected.state === "revoked" ? { revokedAt: new Date(projected.updatedAt) } : {}),
        rowVersion: projected.rowVersion,
        createdByUserId: ownerUserId,
        createdAt: observedAt,
      });
    }
  }
}

type SnapshotQuota = ControlSnapshotProjection["quotaProfiles"][number];
type SnapshotProfile = ControlSnapshotProjection["processingProfiles"][number];
type SnapshotRelease = ControlSnapshotProjection["sourceReleases"][number];

function quotaDefinitionFromSnapshot(projected: SnapshotQuota) {
  return {
    quotaProfileId: projected.id,
    code: projected.code,
    version: projected.version,
    definitionChecksum: projected.definitionChecksum,
    targetState: projected.state === "active" ? ("active" as const) : ("draft" as const),
    maxFileBytes: projected.maxFileBytes,
    maxFilesPerJob: projected.maxFilesPerJob,
    maxPendingIngressBytes: projected.maxPendingIngressBytes,
    maxRetainedSources: projected.maxRetainedSources,
    maxActiveJobs: projected.maxActiveJobs,
    maxQueuedOrRunningJobs: projected.maxQueuedOrRunningJobs,
    maxProviderJobsPerDay: projected.maxProviderJobsPerDay,
    maxResultBytes: projected.maxResultBytes,
    providerTokenLimit: projected.providerTokenLimit,
    providerBudgetMicrousd: projected.providerBudgetMicrousd,
  };
}

function processingProfileDefinitionFromSnapshot(projected: SnapshotProfile) {
  return {
    processingProfileId: projected.id,
    familyId: projected.familyId,
    version: projected.version,
    displayName: projected.displayName,
    definitionChecksum: projected.checksum,
    targetState: projected.state === "published" ? ("published" as const) : ("draft" as const),
    allowedSourceModes: projected.allowedSourceModes,
    allowedRequestKinds: projected.allowedRequestKinds,
    retrievalLimit: projected.retrievalLimit,
    outputCharacterLimit: projected.outputCharacterLimit,
    citationExcerptLimit: projected.citationExcerptLimit,
    providerTokenLimit: projected.providerTokenLimit,
    providerBudgetMicrousd: projected.providerBudgetMicrousd,
    semanticProcessingAllowed: projected.semanticProcessingAllowed,
    ontologyChecksum: projected.ontologyChecksum,
    terminologyChecksum: projected.terminologyChecksum,
    readingProtocolChecksum: projected.readingProtocolChecksum,
    systemPromptChecksum: projected.systemPromptChecksum,
    modelPolicy: projected.modelPolicy,
    maxInputTokens: projected.maxInputTokens,
    maxOutputTokens: projected.maxOutputTokens,
  };
}

function sourceReleaseDefinitionFromSnapshot(projected: SnapshotRelease) {
  return {
    sourceReleaseId: projected.id,
    familyId: projected.familyId,
    processingProfileId: projected.processingProfileId,
    version: projected.version,
    definitionChecksum: projected.checksum,
    targetState: projected.state === "published" ? ("published" as const) : ("draft" as const),
    aliases: projected.aliases,
  };
}

export function compileProcessingProfile(projected: SnapshotProfile) {
  const memberUploadsAllowed = projected.allowedSourceModes.some(
    (mode) => mode !== "published_corpus",
  );
  const ownerCorpusAllowed = projected.allowedSourceModes.some((mode) => mode !== "member_uploads");
  return {
    sourceScope: ownerCorpusAllowed
      ? memberUploadsAllowed
        ? "member_uploads_and_published_corpus"
        : "published_corpus_only"
      : "member_uploads_only",
    allowedRequestKinds: [
      ...(projected.allowedRequestKinds.includes("chat") ? ["chat"] : []),
      ...(projected.allowedRequestKinds.some((kind) => kind !== "chat") ? ["artifact"] : []),
    ],
    allowedArtifactKinds: projected.allowedRequestKinds.filter((kind) => kind !== "chat"),
    retrievalLimit: projected.retrievalLimit,
    outputTokenLimit: projected.maxOutputTokens,
    outputCharacterLimit: projected.outputCharacterLimit,
    citationExcerptLimit: projected.citationExcerptLimit,
    providerAllowanceMicrousd: projected.providerBudgetMicrousd,
    modelPolicyId: projected.modelPolicy.id,
    modelPolicyChecksum: projected.modelPolicy.checksum,
    maxInputTokens: projected.maxInputTokens,
    maxOutputTokens: projected.maxOutputTokens,
    semanticProviderAllowed: projected.semanticProcessingAllowed,
    ownerCorpusAllowed,
  };
}

async function loadLocalOwnerUserId(
  transaction: RelayTransaction,
  ownerTenantId: string,
): Promise<string> {
  const owner = await transaction.query.workspaceMembers.findFirst({
    where: (table, operators) =>
      operators.and(operators.eq(table.tenantId, ownerTenantId), operators.eq(table.role, "owner")),
  });
  if (!owner) throw new LocalRelayConflictError("local_owner_membership_missing");
  return owner.userId;
}

function readDefinitionLimit(definition: Record<string, unknown>, key: string): number {
  const value = definition[key];
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new LocalRelayConflictError("control_snapshot_quota_definition_invalid");
  }
  return value as number;
}

/** Rejects a locally persisted owner command whose typed definition no longer matches its hash. */
export function assertOwnerCommandDefinitionIntegrity(command: OwnerControlCommand): void {
  let actual: string | undefined;
  let expected: string | undefined;
  if (command.commandKind === "publish_quota_definition") {
    actual = sha256Hex(canonicalQuotaDefinition(command.definition));
    expected = command.definition.definitionChecksum;
  } else if (command.commandKind === "publish_profile_definition") {
    actual = sha256Hex(canonicalProcessingProfileDefinition(command.definition));
    expected = command.definition.definitionChecksum;
  } else if (command.commandKind === "publish_source_release_definition") {
    actual = sha256Hex(canonicalSourceReleaseDefinition(command.definition));
    expected = command.definition.definitionChecksum;
  }
  if (actual !== undefined && actual !== expected) {
    throw new LocalRelayConflictError("owner_definition_checksum_conflict");
  }
}

/** Local-only stable binding; it is not a Netlify Identity subject hash and contains no PII. */
export function localCloudMemberBindingSha256(input: {
  ownerTenantId: string;
  internalMemberId: string;
}): string {
  assertUuid(input.ownerTenantId, "owner tenant ID");
  assertUuid(input.internalMemberId, "internal member ID");
  return sha256Hex(
    canonicalizeJson({
      bindingVersion: "agng-local-cloud-member-binding-v1",
      protocolVersion: "1.0.0",
      ownerTenantId: input.ownerTenantId,
      internalMemberId: input.internalMemberId,
    }),
  );
}

export function validateControlSnapshotAdvance(input: {
  currentCursor?: string;
  currentChecksum?: string;
  currentGeneratedAt?: string;
  incomingCursor: string;
  incomingChecksum: string;
  incomingGeneratedAt: string;
}): "apply" | "replay" {
  const incomingCursor = BigInt(input.incomingCursor);
  const currentCursor = BigInt(input.currentCursor ?? "0");
  if (incomingCursor < currentCursor) {
    throw new LocalRelayConflictError("control_snapshot_cursor_regression");
  }
  if (incomingCursor === currentCursor && input.currentCursor !== undefined) {
    if (input.currentChecksum !== input.incomingChecksum) {
      throw new LocalRelayConflictError("control_snapshot_cursor_checksum_conflict");
    }
    return "replay";
  }
  if (
    input.currentGeneratedAt !== undefined &&
    Date.parse(input.incomingGeneratedAt) < Date.parse(input.currentGeneratedAt)
  ) {
    throw new LocalRelayConflictError("control_snapshot_generated_at_regression");
  }
  return "apply";
}

export function shouldApplyControlResourceVersion(
  tombstoneRowVersion: number | undefined,
  candidateRowVersion: number,
): boolean {
  void candidateRowVersion;
  // A cloud internal UUID is never reused. Once tombstoned, no later page may resurrect it even
  // if a malformed producer supplies a larger row version.
  return tombstoneRowVersion === undefined;
}

async function persistSnapshotTombstones(input: {
  transaction: RelayTransaction;
  ownerTenantId: string;
  snapshot: ControlSnapshotProjection;
  observedAt: Date;
}): Promise<void> {
  const { transaction, ownerTenantId, snapshot, observedAt } = input;
  for (const tombstone of snapshot.tombstones) {
    const existing = await transaction.query.cloudControlTombstones.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.resourceKind, tombstone.resourceKind),
          operators.eq(table.resourceId, tombstone.resourceId),
        ),
    });
    if (!existing) {
      await transaction.insert(cloudControlTombstones).values({
        tenantId: ownerTenantId,
        resourceKind: tombstone.resourceKind,
        resourceId: tombstone.resourceId,
        sequence: tombstone.sequence,
        rowVersion: tombstone.rowVersion,
        changedAt: new Date(tombstone.changedAt),
        createdAt: observedAt,
        updatedAt: observedAt,
      });
      continue;
    }
    if (
      existing.rowVersion > tombstone.rowVersion ||
      (existing.rowVersion === tombstone.rowVersion &&
        BigInt(existing.sequence) >= BigInt(tombstone.sequence))
    ) {
      continue;
    }
    await transaction
      .update(cloudControlTombstones)
      .set({
        sequence: tombstone.sequence,
        rowVersion: tombstone.rowVersion,
        changedAt: new Date(tombstone.changedAt),
        updatedAt: observedAt,
      })
      .where(buildCloudControlTombstoneIdentityPredicate(ownerTenantId, existing.id));
  }
}

async function isControlResourceTombstoned(
  transaction: RelayTransaction,
  ownerTenantId: string,
  resourceKind: ControlSnapshotProjection["tombstones"][number]["resourceKind"],
  resourceId: string,
  candidateRowVersion: number,
): Promise<boolean> {
  const tombstone = await transaction.query.cloudControlTombstones.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, ownerTenantId),
        operators.eq(table.resourceKind, resourceKind),
        operators.eq(table.resourceId, resourceId),
      ),
  });
  return !shouldApplyControlResourceVersion(tombstone?.rowVersion, candidateRowVersion);
}

async function applySnapshotTombstones(input: {
  transaction: RelayTransaction;
  ownerTenantId: string;
  snapshot: ControlSnapshotProjection;
  observedAt: Date;
}): Promise<void> {
  const { transaction, ownerTenantId, snapshot, observedAt } = input;
  for (const tombstone of snapshot.tombstones) {
    if (tombstone.resourceKind === "member") {
      const row = await transaction.query.cloudMemberMappings.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.cloudMemberId, tombstone.resourceId),
          ),
      });
      if (row && row.rowVersion <= tombstone.rowVersion) {
        await transaction
          .update(cloudMemberMappings)
          .set({
            accountStatus: "deleted",
            providerAllowanceMicrousd: 0,
            providerJobsPerDay: 0,
            providerTokensPerDay: 0,
            deletedAt: row.deletedAt ?? new Date(tombstone.changedAt),
            rowVersion: tombstone.rowVersion,
            updatedAt: observedAt,
          })
          .where(buildCloudMemberMappingIdentityPredicate(ownerTenantId, row.id));
      }
      continue;
    }
    if (tombstone.resourceKind === "device") {
      const row = await transaction.query.cloudBridgeDevices.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.deviceId, tombstone.resourceId),
          ),
      });
      if (row && row.rowVersion <= tombstone.rowVersion) {
        await transaction
          .update(cloudBridgeDevices)
          .set({
            status: "revoked",
            revokedAt: row.revokedAt ?? new Date(tombstone.changedAt),
            rowVersion: tombstone.rowVersion,
            updatedAt: observedAt,
          })
          .where(buildCloudBridgeDevicePredicate(ownerTenantId, row.deviceId));
      }
      continue;
    }
    if (tombstone.resourceKind === "quota_profile") {
      const rows = await transaction.query.cloudQuotaDefinitions.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.publicQuotaProfileId, tombstone.resourceId),
          ),
      });
      for (const row of rows) {
        if (row.rowVersion > tombstone.rowVersion) continue;
        await transaction
          .update(cloudQuotaDefinitions)
          .set({ status: "retired", rowVersion: tombstone.rowVersion, updatedAt: observedAt })
          .where(buildCloudQuotaDefinitionIdentityPredicate(ownerTenantId, row.id));
      }
      continue;
    }
    if (tombstone.resourceKind === "processing_profile") {
      const rows = await transaction.query.cloudProcessingProfiles.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.publicProfileId, tombstone.resourceId),
          ),
      });
      for (const row of rows) {
        if (row.rowVersion > tombstone.rowVersion) continue;
        await transaction
          .update(cloudProcessingProfiles)
          .set({
            status: "revoked",
            revokedAt: row.revokedAt ?? new Date(tombstone.changedAt),
            rowVersion: tombstone.rowVersion,
            updatedAt: observedAt,
          })
          .where(buildCloudProcessingProfileIdentityPredicate(ownerTenantId, row.id));
      }
      continue;
    }
    if (tombstone.resourceKind === "source_release") {
      const rows = await transaction.query.cloudSourceReleases.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.publicReleaseId, tombstone.resourceId),
          ),
      });
      for (const row of rows) {
        if (row.rowVersion > tombstone.rowVersion) continue;
        await transaction
          .update(cloudSourceReleases)
          .set({
            status: "revoked",
            revokedAt: row.revokedAt ?? new Date(tombstone.changedAt),
            rowVersion: tombstone.rowVersion,
          })
          .where(buildCloudSourceReleaseIdentityPredicate(ownerTenantId, row.id));
      }
      continue;
    }
    if (tombstone.resourceKind === "job") {
      const row = await transaction.query.cloudJobMappings.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.cloudJobId, tombstone.resourceId),
          ),
      });
      if (row && row.leaseRowVersion <= tombstone.rowVersion) {
        await transaction
          .update(cloudJobMappings)
          .set({
            status: "cancelled",
            cancellationRequestedAt: row.cancellationRequestedAt ?? new Date(tombstone.changedAt),
            leaseRowVersion: tombstone.rowVersion,
            updatedAt: observedAt,
          })
          .where(buildCloudJobMappingPredicate(ownerTenantId, row.cloudJobId));
      }
      continue;
    }
    if (tombstone.resourceKind === "upload") {
      const rows = await transaction.query.cloudImportedUploads.findMany({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, ownerTenantId),
            operators.eq(table.cloudUploadId, tombstone.resourceId),
          ),
      });
      for (const row of rows) {
        await transaction
          .update(cloudImportedUploads)
          .set({ status: "deleted", deletedAt: row.deletedAt ?? new Date(tombstone.changedAt) })
          .where(buildCloudImportedUploadIdentityPredicate(ownerTenantId, row.id));
      }
    }
  }
}

async function hasPendingSafetyFence(
  transaction: RelayTransaction,
  ownerTenantId: string,
  targetType: string,
  targetId: string,
  commandKinds: readonly string[],
): Promise<boolean> {
  const pending = await transaction.query.cloudAdminCommands.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, ownerTenantId),
        operators.eq(table.targetType, targetType),
        operators.eq(table.targetId, targetId),
        operators.inArray(table.status, ["pending", "sent"]),
        operators.inArray(table.commandKind, [...commandKinds]),
      ),
  });
  return Boolean(pending);
}

/**
 * Mirrors only an exact successful cloud mutation receipt. Restrictive local changes may be
 * applied earlier, but every resume/reactivation path enters here only after the authoritative
 * response. Missing mirrors are left for the versioned control snapshot bootstrap.
 */
async function applyAuthoritativeOwnerCommandResult(input: {
  transaction: RelayTransaction;
  ownerTenantId: string;
  command: OwnerControlCommand;
  rowVersion: number;
  reconciledAt: Date;
}): Promise<void> {
  const { transaction, ownerTenantId, command, rowVersion, reconciledAt } = input;
  if (!Number.isSafeInteger(rowVersion) || rowVersion < 0) {
    throw new LocalRelayConflictError("owner_command_row_version_invalid");
  }

  if (
    command.commandKind === "set_global_intake" ||
    command.commandKind === "pause_provider_spend" ||
    command.commandKind === "resume_provider_spend"
  ) {
    // The generic mutation receipt proves that the exact command was consumed, but it does not
    // carry the resulting global state. Never infer a resume from command intent. The next signed,
    // checksummed control snapshot is the sole relaxation path; restrictive local fences remain.
    return;
  }

  if (command.commandKind === "resolve_provider_uncertainty") {
    const [job] = await transaction
      .select()
      .from(cloudJobMappings)
      .where(buildCloudJobMappingPredicate(ownerTenantId, command.jobId))
      .limit(1)
      .for("update");
    if (!job) {
      throw new LocalRelayConflictError("provider_uncertainty_resolution_job_conflict");
    }
    const [authorization] = await transaction
      .select()
      .from(cloudProviderExecutionAuthorizations)
      .where(
        buildProviderAuthorizationIncidentPredicate(
          ownerTenantId,
          job.id,
          command.providerAuthorizationId,
        ),
      )
      .limit(1)
      .for("update");
    if (!authorization) {
      throw new LocalRelayConflictError("provider_uncertainty_resolution_incident_missing");
    }
    const transition = resolveProviderUncertaintyLocalTransition({
      authorization,
      command,
      authoritativeJobRowVersion: rowVersion,
      reconciledAt,
    });
    if (transition.duplicate) return;
    const [resolved] = await transaction
      .update(cloudProviderExecutionAuthorizations)
      .set(transition.patch)
      .where(buildProviderAuthorizationIdentityPredicate(ownerTenantId, authorization.id))
      .returning({ id: cloudProviderExecutionAuthorizations.id });
    if (!resolved) {
      throw new LocalRelayConflictError("provider_uncertainty_resolution_state_conflict");
    }
    await transaction
      .update(cloudJobMappings)
      .set({ leaseRowVersion: Math.max(job.leaseRowVersion, rowVersion), updatedAt: reconciledAt })
      .where(buildCloudJobMappingPredicate(ownerTenantId, command.jobId));
    return;
  }

  if (
    command.commandKind === "set_member_status" ||
    command.commandKind === "reject_member" ||
    command.commandKind === "reactivate_member" ||
    command.commandKind === "revoke_member" ||
    command.commandKind === "initiate_account_deletion" ||
    command.commandKind === "assign_quota_profile"
  ) {
    const member = await transaction.query.cloudMemberMappings.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudMemberId, command.memberId),
        ),
    });
    if (!member || member.rowVersion > rowVersion) return;
    const accountStatus =
      command.commandKind === "set_member_status"
        ? command.targetStatus
        : command.commandKind === "reactivate_member"
          ? "active"
          : command.commandKind === "initiate_account_deletion"
            ? "deletion_pending"
            : command.commandKind === "assign_quota_profile"
              ? member.accountStatus
              : "suspended";
    await transaction
      .update(cloudMemberMappings)
      .set({
        accountStatus,
        ...(command.commandKind === "assign_quota_profile"
          ? {
              quotaProfileVersion: command.quotaProfileId,
              // The strict snapshot supplies the exact allowance. Until then a changed quota is
              // fail-closed locally rather than retaining a potentially larger old allowance.
              providerAllowanceMicrousd: 0,
            }
          : {}),
        ...(accountStatus === "suspended" ? { suspendedAt: reconciledAt } : {}),
        ...(accountStatus === "deletion_pending" ? { suspendedAt: reconciledAt } : {}),
        rowVersion,
        updatedAt: reconciledAt,
      })
      .where(buildCloudMemberMappingIdentityPredicate(ownerTenantId, member.id));
    return;
  }

  if (
    command.commandKind === "revoke_device" ||
    command.commandKind === "unpair_device" ||
    command.commandKind === "begin_device_rotation" ||
    command.commandKind === "re_pair_station"
  ) {
    const device = await transaction.query.cloudBridgeDevices.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.deviceId, command.targetDeviceId),
        ),
    });
    if (!device || device.rowVersion > rowVersion) return;
    await transaction
      .update(cloudBridgeDevices)
      .set({
        status:
          command.commandKind === "revoke_device"
            ? "revoked"
            : command.commandKind === "unpair_device"
              ? "unpaired"
              : "paused",
        ...(command.commandKind === "revoke_device" ? { revokedAt: reconciledAt } : {}),
        ...(command.commandKind === "unpair_device" ? { unpairedAt: reconciledAt } : {}),
        rowVersion,
        updatedAt: reconciledAt,
      })
      .where(buildCloudBridgeDevicePredicate(ownerTenantId, command.targetDeviceId));
    return;
  }

  if (command.commandKind === "publish_profile" || command.commandKind === "revoke_profile") {
    const profile = await transaction.query.cloudProcessingProfiles.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.publicProfileId, command.processingProfileId),
          operators.eq(table.rowVersion, command.expectedRowVersion),
        ),
    });
    if (!profile || profile.rowVersion > rowVersion) return;
    await transaction
      .update(cloudProcessingProfiles)
      .set({
        status: command.commandKind === "publish_profile" ? "active" : "revoked",
        ...(command.commandKind === "publish_profile"
          ? { effectiveAt: reconciledAt, revokedAt: null }
          : { revokedAt: reconciledAt }),
        rowVersion,
        updatedAt: reconciledAt,
      })
      .where(buildCloudProcessingProfileIdentityPredicate(ownerTenantId, profile.id));
    return;
  }

  if (
    command.commandKind === "publish_source_release" ||
    command.commandKind === "revoke_source_release"
  ) {
    const release = await transaction.query.cloudSourceReleases.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.publicReleaseId, command.sourceReleaseId),
          operators.eq(table.rowVersion, command.expectedRowVersion),
        ),
    });
    if (!release || release.rowVersion > rowVersion) return;
    await transaction
      .update(cloudSourceReleases)
      .set({
        status: command.commandKind === "publish_source_release" ? "active" : "revoked",
        ...(command.commandKind === "publish_source_release"
          ? { effectiveAt: reconciledAt, revokedAt: null }
          : { revokedAt: reconciledAt }),
        rowVersion,
      })
      .where(buildCloudSourceReleaseIdentityPredicate(ownerTenantId, release.id));
    return;
  }

  if (command.commandKind === "cancel_job") {
    const mapping = await transaction.query.cloudJobMappings.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudJobId, command.jobId),
        ),
    });
    if (!mapping || mapping.leaseRowVersion > rowVersion) return;
    await transaction
      .update(cloudJobMappings)
      .set({
        cancellationRequestedAt: mapping.cancellationRequestedAt ?? reconciledAt,
        leaseRowVersion: rowVersion,
        status: "cancelled",
        updatedAt: reconciledAt,
      })
      .where(buildCloudJobMappingPredicate(ownerTenantId, command.jobId));
  }
}

export function resolveProviderUncertaintyLocalTransition(input: {
  authorization: Pick<
    typeof cloudProviderExecutionAuthorizations.$inferSelect,
    | "status"
    | "uncertaintyReceiptSha256"
    | "uncertaintyResolutionBasis"
    | "uncertaintyResolutionEvidenceSha256"
    | "uncertaintyResolutionCommandId"
    | "uncertaintyResolutionCommandSha256"
    | "uncertaintyResolutionJobRowVersion"
    | "rowVersion"
  >;
  command: Extract<OwnerControlCommand, { commandKind: "resolve_provider_uncertainty" }>;
  authoritativeJobRowVersion: number;
  reconciledAt: Date;
}):
  | { duplicate: true }
  | {
      duplicate: false;
      patch: {
        status: "resolved_uncertain";
        uncertaintyResolutionBasis: "exact_provider_dashboard" | "conservative_maximum";
        uncertaintyResolutionEvidenceSha256: string;
        uncertaintyResolutionCommandId: string;
        uncertaintyResolutionCommandSha256: string;
        uncertaintyResolutionJobRowVersion: number;
        uncertaintyResolvedAt: Date;
        lastSafeErrorCode: null;
        rowVersion: number;
        updatedAt: Date;
      };
    } {
  const { authorization, command, authoritativeJobRowVersion, reconciledAt } = input;
  if (
    !authorization.uncertaintyReceiptSha256 ||
    !Number.isSafeInteger(authoritativeJobRowVersion) ||
    authoritativeJobRowVersion !== command.expectedRowVersion
  ) {
    throw new LocalRelayConflictError("provider_uncertainty_resolution_incident_missing");
  }
  if (authorization.status === "resolved_uncertain") {
    if (
      authorization.uncertaintyResolutionBasis !== command.resolutionBasis ||
      authorization.uncertaintyResolutionEvidenceSha256 !== command.resolutionEvidenceSha256 ||
      authorization.uncertaintyResolutionCommandId !== command.commandId ||
      authorization.uncertaintyResolutionCommandSha256 !== command.commandSha256 ||
      authorization.uncertaintyResolutionJobRowVersion !== authoritativeJobRowVersion
    ) {
      throw new LocalRelayConflictError("provider_uncertainty_resolution_receipt_conflict");
    }
    return { duplicate: true };
  }
  if (authorization.status !== "uncertain") {
    throw new LocalRelayConflictError("provider_uncertainty_resolution_state_conflict");
  }
  return {
    duplicate: false,
    patch: {
      status: "resolved_uncertain",
      uncertaintyResolutionBasis: command.resolutionBasis,
      uncertaintyResolutionEvidenceSha256: command.resolutionEvidenceSha256,
      uncertaintyResolutionCommandId: command.commandId,
      uncertaintyResolutionCommandSha256: command.commandSha256,
      uncertaintyResolutionJobRowVersion: authoritativeJobRowVersion,
      uncertaintyResolvedAt: reconciledAt,
      lastSafeErrorCode: null,
      rowVersion: authorization.rowVersion + 1,
      updatedAt: reconciledAt,
    },
  };
}

/** Safety-critical reconciliation never becomes locally terminal solely because responses vanish. */
export function resolveOwnerCommandRetryTransition(input: {
  attemptCount: number;
  retryUntilAuthoritative: boolean;
}): { attemptCount: number; status: "sent" | "failed" } {
  if (
    !Number.isSafeInteger(input.attemptCount) ||
    input.attemptCount < 0 ||
    input.attemptCount > 20
  ) {
    throw new TypeError("Owner command attempt count is invalid.");
  }
  const attemptCount = Math.min(input.attemptCount + 1, 20);
  return {
    attemptCount,
    status: !input.retryUntilAuthoritative && attemptCount >= 20 ? "failed" : "sent",
  };
}

async function markProviderRetry(input: {
  db: Database;
  ownerTenantId: string;
  localAuthorizationId: string;
  expectedStatus:
    | "requested"
    | "start_requested"
    | "abort_requested"
    | "release_requested"
    | "settlement_pending"
    | "uncertain";
  safeErrorCode: string;
  nextAttemptAt: Date;
  now: () => Date;
}): Promise<void> {
  await input.db.transaction(async (transaction) => {
    const [request] = await transaction
      .select()
      .from(cloudProviderExecutionAuthorizations)
      .where(
        buildProviderAuthorizationIdentityPredicate(
          input.ownerTenantId,
          input.localAuthorizationId,
        ),
      )
      .limit(1)
      .for("update");
    if (!request || request.status !== input.expectedStatus) return;
    const attemptCount = Math.min(20, request.attemptCount + 1);
    await transaction
      .update(cloudProviderExecutionAuthorizations)
      .set({
        // Once a cloud start may have committed or a local provider call has completed, exact
        // reconciliation is mandatory for any duration. Never convert these durable outboxes to
        // uncertain merely because the station slept or the network stayed unavailable.
        status:
          attemptCount >= 20 && input.expectedStatus === "requested"
            ? "denied"
            : input.expectedStatus,
        attemptCount,
        nextAttemptAt: input.nextAttemptAt,
        lastSafeErrorCode: safeError(input.safeErrorCode),
        rowVersion: request.rowVersion + 1,
        updatedAt: input.now(),
      })
      .where(
        buildProviderAuthorizationIdentityPredicate(
          input.ownerTenantId,
          input.localAuthorizationId,
        ),
      );
  });
}

async function loadUpdatedMapping(
  transaction: RelayTransaction,
  tenantId: string,
  cloudJobId: string,
): Promise<typeof cloudJobMappings.$inferSelect> {
  const mapping = await transaction.query.cloudJobMappings.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, tenantId),
        operators.eq(table.cloudJobId, cloudJobId),
      ),
  });
  if (!mapping) throw new LocalRelayConflictError("cloud_acceptance_missing");
  return mapping;
}

async function resolveSourceReleaseId(
  transaction: RelayTransaction,
  tenantId: string,
  claim: ClaimedJobPayload,
): Promise<string | undefined> {
  if (claim.sourceScope === "member_uploads") return undefined;
  const releaseId = claim.frozenProfile.releaseId;
  const releaseVersion = claim.frozenProfile.releaseVersion;
  const releaseChecksum = claim.frozenProfile.releaseChecksum;
  if (!releaseId || !releaseVersion || !releaseChecksum) {
    throw new LocalRelayConflictError("source_release_incomplete");
  }
  const release = await transaction.query.cloudSourceReleases.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, tenantId),
        operators.eq(table.publicReleaseId, releaseId),
        operators.eq(table.version, releaseVersion),
        operators.eq(table.bindingSha256, releaseChecksum),
        operators.eq(table.status, "active"),
      ),
  });
  if (!release) throw new LocalRelayConflictError("source_release_not_active");
  if (
    !release.exactDefinition ||
    sha256Hex(
      canonicalSourceReleaseDefinition(
        release.exactDefinition as Parameters<typeof canonicalSourceReleaseDefinition>[0],
      ),
    ) !== release.bindingSha256
  ) {
    throw new LocalRelayConflictError("source_release_definition_conflict");
  }
  return release.id;
}

function assertExistingAcceptance(
  existing: typeof cloudJobMappings.$inferSelect,
  memberMappingId: string,
  claim: ClaimedJobPayload,
  claimEnvelopeSha256: string,
): void {
  if (
    existing.cloudJobId !== claim.jobId ||
    existing.cloudMemberMappingId !== memberMappingId ||
    existing.cloudIdempotencyKey !== claim.idempotencyKey ||
    existing.requestSha256 !== claim.canonicalRequestSha256 ||
    existing.claimEnvelopeSha256 !== claimEnvelopeSha256
  ) {
    throw new LocalRelayConflictError("cloud_claim_idempotency_conflict");
  }
}

function toStoredAcceptance(
  mapping: typeof cloudJobMappings.$inferSelect,
  memberTenantId: string,
): StoredLocalAcceptance {
  if (!mapping.localRunId) throw new LocalRelayConflictError("local_run_identity_missing");
  return {
    mappingId: mapping.id,
    cloudJobId: mapping.cloudJobId,
    cloudIdempotencyKey: mapping.cloudIdempotencyKey,
    claimEnvelopeSha256: mapping.claimEnvelopeSha256,
    memberTenantId,
    localRunId: mapping.localRunId,
    ...(mapping.queueJobId ? { queueJobId: mapping.queueJobId } : {}),
    status: mapping.status,
  };
}

function localStatusForEvent(state: JobEvent["state"]): StoredLocalAcceptance["status"] {
  switch (state) {
    case "importing_local":
    case "accepted_local":
      return "accepted_local";
    case "running_local":
      return "running_local";
    case "result_pending_delivery":
      return "result_pending_delivery";
    case "completed":
      return "completed";
    case "cancel_requested":
    case "cancelled":
      return "cancelled";
    case "deleting":
      return "deleting";
    case "deleted":
      return "deleted";
    case "failed_retryable":
    case "failed_terminal":
      return "failed";
    default:
      throw new LocalRelayConflictError("progress_state_not_local");
  }
}

function progressProjection(
  input: {
    eventSequence: number;
    state: string;
    safeCode: string;
    safeMessage: string;
    progressPercent: number | null;
    retryable: boolean;
    occurredAt: Date;
  },
  jobId: string,
): JsonValue {
  return {
    protocolVersion: "1.0.0",
    jobId,
    sequence: input.eventSequence,
    state: input.state,
    safeCode: input.safeCode,
    safeMessage: input.safeMessage,
    ...(input.progressPercent === null ? {} : { progressPercent: input.progressPercent }),
    retryable: input.retryable,
    occurredAt: input.occurredAt.toISOString(),
  };
}

function progressHash(event: JobEvent): string {
  return sha256Hex(canonicalizeJson(event as JsonValue));
}

function readProjectionSequence(value: Record<string, unknown>): number {
  const sequence = value.sequence;
  if (!Number.isSafeInteger(sequence) || (sequence as number) < 1) {
    throw new LocalRelayConflictError("progress_projection_invalid");
  }
  return sequence as number;
}

function safeError(value: string): string {
  return /^[a-z][a-z0-9_]{0,79}$/u.test(value) ? value : "delivery_failed";
}

function assertUuid(value: string, label: string): void {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(value)) {
    throw new TypeError(`${label} must be a UUID.`);
  }
}

function assertSha256(value: string, label: string): void {
  if (!/^[a-f0-9]{64}$/u.test(value)) throw new TypeError(`${label} must be SHA-256 hex.`);
}
