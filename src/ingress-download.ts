import { randomUUID } from "node:crypto";

import {
  CLOUD_PROTOCOL_VERSION,
  IngressDownloadCapabilitySchema,
  canonicalizeJson,
  sha256Hex,
  type JsonValue,
} from "@agng/cloud-contracts";
import {
  auditEvents,
  buildCloudIngressOperationIdentityPredicate,
  cloudImportedUploads,
  cloudIngressDownloadOperations,
  type Database,
} from "@agng/db";
import { CloudPrivateStorage } from "@agng/shared";

import type { CloudBridgeConfig } from "./config.js";
import {
  LocalRelayConflictError,
  type LocalIngressBoundary,
  type LocalQueueAcceptanceInput,
} from "./local-relay.js";
import type { SignedBridgeClient } from "./signed-client.js";

const MAX_INGRESS_BYTES = 10 * 1024 * 1024;

/**
 * Obtains one narrowly scoped cloud capability at a time, verifies the exact response body, and
 * persists only opaque local evidence. Capability URLs and source bodies never enter Redis/logs.
 */
export function createProductionIngressBoundary(input: {
  db: Database;
  ownerTenantId: string;
  deviceId: string;
  config: CloudBridgeConfig & { downloadOrigin: URL };
  client: SignedBridgeClient;
  storage?: CloudPrivateStorage;
  fetchImplementation?: typeof fetch;
  now?: () => Date;
}): LocalIngressBoundary {
  const storage = input.storage ?? new CloudPrivateStorage();
  const fetchImplementation = input.fetchImplementation ?? fetch;
  const now = input.now ?? (() => new Date());

  return {
    async prepare(acceptance) {
      for (const upload of acceptance.claim.uploads) {
        const existing = await loadExisting(
          input.db,
          input.ownerTenantId,
          acceptance.memberTenantId,
          upload.uploadId,
        );
        if (existing) {
          assertPersistedUpload(existing, acceptance, upload);
          const verified = await storage.hasVerifiedIngress({
            locator: existing.storageLocator,
            memberTenantId: acceptance.memberTenantId,
            uploadId: upload.uploadId,
            expectedSha256: upload.expectedSha256,
            expectedBytes: upload.expectedBytes,
          });
          if (!verified) throw new LocalRelayConflictError("local_ingress_evidence_missing");
          continue;
        }

        const orphanedStorageLocator = await storage.recoverVerifiedIngress({
          memberTenantId: acceptance.memberTenantId,
          uploadId: upload.uploadId,
          expectedSha256: upload.expectedSha256,
          expectedBytes: upload.expectedBytes,
        });
        // The UUID and complete lease binding are committed before the external request. A lost
        // response retries the identical signed operation while it can still be live. Once the
        // old capability is provably expired (or the cloud has issued a reconciled lease), the
        // same durable row advances to a fresh generation without changing the source identity.
        const operation = await prepareIngressOperation(
          input.db,
          input.ownerTenantId,
          acceptance,
          upload,
          Boolean(orphanedStorageLocator),
          now(),
        );
        if (
          orphanedStorageLocator &&
          operation.downloadAuthorizationId &&
          operation.capabilitySha256
        ) {
          const recovered = await persistImportedUpload({
            db: input.db,
            ownerTenantId: input.ownerTenantId,
            acceptance,
            upload,
            operationId: operation.operationId,
            storageLocator: orphanedStorageLocator,
            downloadAuthorizationId: operation.downloadAuthorizationId,
            capabilitySha256: operation.capabilitySha256,
            at: now(),
          });
          if (!recovered) {
            const raced = await loadExisting(
              input.db,
              input.ownerTenantId,
              acceptance.memberTenantId,
              upload.uploadId,
            );
            if (!raced) throw new LocalRelayConflictError("local_ingress_persistence_failed");
            assertPersistedUpload(raced, acceptance, upload);
          }
          continue;
        }
        const capability = IngressDownloadCapabilitySchema.parse(
          await input.client.request<JsonValue>({
            protocolVersion: CLOUD_PROTOCOL_VERSION,
            operation: "authorize_ingress_download",
            deviceId: input.deviceId,
            operationId: operation.operationId,
            idempotencyKey: operation.idempotencyKey,
            jobId: acceptance.claim.jobId,
            leaseTokenSha256: operation.leaseTokenSha256,
            expectedRowVersion: operation.expectedRowVersion,
            uploadId: upload.uploadId,
            objectId: upload.objectId,
            opaqueObjectKey: upload.opaqueObjectKey,
            expectedBytes: upload.expectedBytes,
            expectedSha256: upload.expectedSha256,
            expectedMediaType: upload.detectedMediaType,
            capabilityLifetimeSeconds: 90,
          }),
        );
        assertCapabilityIdentity(
          capability,
          operation.operationId,
          acceptance,
          upload,
          input.config.downloadOrigin,
        );
        const capabilitySha256 = sha256Hex(canonicalizeJson(capability));
        await persistIngressAuthorization({
          db: input.db,
          ownerTenantId: input.ownerTenantId,
          operation,
          authorizationId: capability.authorizationId,
          capabilitySha256,
          capabilityExpiresAt: new Date(capability.expiresAt),
          at: now(),
        });

        // The exact protected file path is checksum-addressed. If the process died after the
        // atomic file rename but before the database transaction, bind that verified file to the
        // already-authorized operation and never issue a second object download.
        let storageLocator = orphanedStorageLocator;
        if (!storageLocator) {
          assertCapabilityFresh(capability, now());
          const bytes = await downloadExactIngressBody({
            capability,
            fetchImplementation,
            now: now(),
          });
          storageLocator = await storage.writeIngress({
            memberTenantId: acceptance.memberTenantId,
            uploadId: upload.uploadId,
            expectedSha256: upload.expectedSha256,
            bytes,
          });
        }
        const created = await persistImportedUpload({
          db: input.db,
          ownerTenantId: input.ownerTenantId,
          acceptance,
          upload,
          operationId: operation.operationId,
          storageLocator,
          downloadAuthorizationId: capability.authorizationId,
          capabilitySha256,
          at: now(),
        });
        if (!created) {
          const raced = await loadExisting(
            input.db,
            input.ownerTenantId,
            acceptance.memberTenantId,
            upload.uploadId,
          );
          if (!raced) throw new LocalRelayConflictError("local_ingress_persistence_failed");
          assertPersistedUpload(raced, acceptance, upload);
        }
      }
    },
  };
}

async function persistIngressAuthorization(input: {
  db: Database;
  ownerTenantId: string;
  operation: typeof cloudIngressDownloadOperations.$inferSelect;
  authorizationId: string;
  capabilitySha256: string;
  capabilityExpiresAt: Date;
  at: Date;
}): Promise<void> {
  await input.db.transaction(async (transaction) => {
    const [locked] = await transaction
      .select()
      .from(cloudIngressDownloadOperations)
      .where(
        buildCloudIngressOperationIdentityPredicate(
          input.ownerTenantId,
          input.operation.operationId,
        ),
      )
      .limit(1)
      .for("update");
    if (!locked) throw new LocalRelayConflictError("ingress_operation_missing");
    if (locked.status === "completed") return;
    if (locked.downloadAuthorizationId) {
      if (
        locked.downloadAuthorizationId !== input.authorizationId ||
        locked.capabilitySha256 !== input.capabilitySha256 ||
        locked.capabilityExpiresAt?.getTime() !== input.capabilityExpiresAt.getTime()
      ) {
        throw new LocalRelayConflictError("ingress_authorization_identity_conflict");
      }
      return;
    }
    await transaction
      .update(cloudIngressDownloadOperations)
      .set({
        status: "authorized",
        authorizationGeneration: Math.max(1, locked.authorizationGeneration),
        downloadAuthorizationId: input.authorizationId,
        capabilitySha256: input.capabilitySha256,
        capabilityExpiresAt: input.capabilityExpiresAt,
        updatedAt: input.at,
      })
      .where(
        buildCloudIngressOperationIdentityPredicate(
          input.ownerTenantId,
          input.operation.operationId,
        ),
      );
  });
}

async function persistImportedUpload(input: {
  db: Database;
  ownerTenantId: string;
  acceptance: LocalQueueAcceptanceInput;
  upload: ClaimedUpload;
  operationId: string;
  storageLocator: string;
  downloadAuthorizationId: string;
  capabilitySha256: string;
  at: Date;
}): Promise<typeof cloudImportedUploads.$inferSelect | undefined> {
  return input.db.transaction(async (transaction) => {
    const [inserted] = await transaction
      .insert(cloudImportedUploads)
      .values({
        tenantId: input.ownerTenantId,
        cloudJobMappingId: input.acceptance.mappingId,
        memberTenantId: input.acceptance.memberTenantId,
        cloudUploadId: input.upload.uploadId,
        cloudObjectId: input.upload.objectId,
        objectKeySha256: sha256Hex(input.upload.opaqueObjectKey),
        sourceSha256: input.upload.expectedSha256,
        expectedBytes: input.upload.expectedBytes,
        mediaType: input.upload.detectedMediaType,
        storageLocator: input.storageLocator,
        downloadAuthorizationId: input.downloadAuthorizationId,
        capabilitySha256: input.capabilitySha256,
        status: "downloaded",
        downloadedAt: input.at,
        updatedAt: input.at,
      })
      .onConflictDoNothing()
      .returning();
    await transaction
      .update(cloudIngressDownloadOperations)
      .set({ status: "completed", completedAt: input.at, updatedAt: input.at })
      .where(buildCloudIngressOperationIdentityPredicate(input.ownerTenantId, input.operationId));
    return inserted;
  });
}

type ClaimedUpload = LocalQueueAcceptanceInput["claim"]["uploads"][number];
type ImportedUpload = typeof cloudImportedUploads.$inferSelect;

async function prepareIngressOperation(
  db: Database,
  ownerTenantId: string,
  acceptance: LocalQueueAcceptanceInput,
  upload: ClaimedUpload,
  verifiedStorageAvailable: boolean,
  at: Date,
): Promise<typeof cloudIngressDownloadOperations.$inferSelect> {
  return db.transaction(async (transaction) => {
    const baseIdempotencyKey = ingressIdempotencyKey(acceptance.claim.jobId, upload.uploadId, 1);
    const leaseTokenSha256 = sha256Hex(acceptance.claim.lease.leaseToken);
    const existing = await transaction.query.cloudIngressDownloadOperations.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudJobMappingId, acceptance.mappingId),
          operators.eq(table.cloudUploadId, upload.uploadId),
        ),
    });
    if (existing) {
      const leaseChanged =
        existing.leaseTokenSha256 !== leaseTokenSha256 ||
        existing.expectedRowVersion !== acceptance.claim.lease.rowVersion;
      const authorizationExpired =
        existing.capabilityExpiresAt !== null &&
        existing.capabilityExpiresAt.getTime() <= at.getTime() + 2_000;
      const unansweredOperationExpired =
        existing.downloadAuthorizationId === null &&
        at.getTime() - existing.updatedAt.getTime() > 125_000;
      const generation = Math.max(1, existing.authorizationGeneration);
      const expectedIdempotencyKeys = new Set([
        ingressIdempotencyKey(acceptance.claim.jobId, upload.uploadId, generation),
        ...(generation === 1 ? [baseIdempotencyKey] : []),
      ]);
      if (
        existing.memberTenantId !== acceptance.memberTenantId ||
        existing.cloudJobMappingId !== acceptance.mappingId ||
        existing.cloudUploadId !== upload.uploadId ||
        !expectedIdempotencyKeys.has(existing.idempotencyKey) ||
        (existing.status === "completed" && !existing.downloadAuthorizationId)
      ) {
        throw new LocalRelayConflictError("ingress_operation_identity_conflict");
      }
      if (
        !verifiedStorageAvailable &&
        existing.status !== "completed" &&
        (leaseChanged || authorizationExpired || unansweredOperationExpired)
      ) {
        const nextGeneration = generation + 1;
        const nextOperationId = randomUUID();
        const [advanced] = await transaction
          .update(cloudIngressDownloadOperations)
          .set({
            operationId: nextOperationId,
            idempotencyKey: ingressIdempotencyKey(
              acceptance.claim.jobId,
              upload.uploadId,
              nextGeneration,
            ),
            leaseTokenSha256,
            expectedRowVersion: acceptance.claim.lease.rowVersion,
            status: "requested",
            authorizationGeneration: nextGeneration,
            downloadAuthorizationId: null,
            capabilitySha256: null,
            capabilityExpiresAt: null,
            completedAt: null,
            updatedAt: at,
          })
          .where(buildCloudIngressOperationIdentityPredicate(ownerTenantId, existing.operationId))
          .returning();
        if (!advanced) {
          throw new LocalRelayConflictError("ingress_operation_rollover_failed");
        }
        await transaction.insert(auditEvents).values({
          tenantId: ownerTenantId,
          action: "cloud_ingress.authorization_generation_advanced",
          resourceType: "cloud_ingress_download_operation",
          resourceId: nextOperationId,
          details: {
            cloudJobId: acceptance.claim.jobId,
            cloudUploadId: upload.uploadId,
            priorOperationId: existing.operationId,
            priorCapabilitySha256: existing.capabilitySha256,
            priorGeneration: generation,
            authorizationGeneration: nextGeneration,
            reason: leaseChanged
              ? "authoritative_lease_reconciled"
              : authorizationExpired
                ? "capability_expired"
                : "authorization_response_window_expired",
          },
        });
        return advanced;
      }
      if (leaseChanged) {
        throw new LocalRelayConflictError("ingress_operation_lease_reconciliation_required");
      }
      return existing;
    }
    const [created] = await transaction
      .insert(cloudIngressDownloadOperations)
      .values({
        tenantId: ownerTenantId,
        cloudJobMappingId: acceptance.mappingId,
        memberTenantId: acceptance.memberTenantId,
        cloudUploadId: upload.uploadId,
        idempotencyKey: baseIdempotencyKey,
        leaseTokenSha256,
        expectedRowVersion: acceptance.claim.lease.rowVersion,
        status: "requested",
        authorizationGeneration: 1,
        createdAt: at,
        updatedAt: at,
      })
      .onConflictDoNothing()
      .returning();
    if (created) return created;
    const raced = await transaction.query.cloudIngressDownloadOperations.findFirst({
      where: (table, operators) =>
        operators.and(
          operators.eq(table.tenantId, ownerTenantId),
          operators.eq(table.cloudJobMappingId, acceptance.mappingId),
          operators.eq(table.cloudUploadId, upload.uploadId),
        ),
    });
    if (!raced) throw new LocalRelayConflictError("ingress_operation_persistence_failed");
    return raced;
  });
}

async function loadExisting(
  db: Database,
  ownerTenantId: string,
  memberTenantId: string,
  cloudUploadId: string,
): Promise<ImportedUpload | undefined> {
  return db.query.cloudImportedUploads.findFirst({
    where: (table, operators) =>
      operators.and(
        operators.eq(table.tenantId, ownerTenantId),
        operators.eq(table.memberTenantId, memberTenantId),
        operators.eq(table.cloudUploadId, cloudUploadId),
        operators.isNull(table.deletedAt),
      ),
  });
}

function assertPersistedUpload(
  existing: ImportedUpload,
  acceptance: LocalQueueAcceptanceInput,
  upload: ClaimedUpload,
): void {
  if (
    existing.memberTenantId !== acceptance.memberTenantId ||
    existing.cloudUploadId !== upload.uploadId ||
    existing.cloudObjectId !== upload.objectId ||
    existing.objectKeySha256 !== sha256Hex(upload.opaqueObjectKey) ||
    existing.sourceSha256 !== upload.expectedSha256 ||
    existing.expectedBytes !== upload.expectedBytes ||
    normalizeMediaType(existing.mediaType) !== normalizeMediaType(upload.detectedMediaType) ||
    existing.status === "quarantined" ||
    existing.status === "deleted"
  ) {
    throw new LocalRelayConflictError("local_ingress_identity_conflict");
  }
}

function assertCapabilityIdentity(
  capability: ReturnType<(typeof IngressDownloadCapabilitySchema)["parse"]>,
  expectedAuthorizationId: string,
  acceptance: LocalQueueAcceptanceInput,
  upload: ClaimedUpload,
  allowedOrigin: URL,
): void {
  const capabilityUrl = new URL(capability.url);
  const expiresAt = Date.parse(capability.expiresAt);
  const mismatch =
    capability.authorizationId !== expectedAuthorizationId
      ? "authorization"
      : capability.jobId !== acceptance.claim.jobId
        ? "job"
        : capability.uploadId !== upload.uploadId || capability.objectId !== upload.objectId
          ? "object"
          : capability.expectedBytes !== upload.expectedBytes ||
              capability.expectedSha256 !== upload.expectedSha256
            ? "content"
            : normalizeMediaType(capability.expectedMediaType) !==
                normalizeMediaType(upload.detectedMediaType)
              ? "media_type"
              : capabilityUrl.origin !== allowedOrigin.origin ||
                  capabilityUrl.username ||
                  capabilityUrl.password
                ? "origin"
                : !Number.isFinite(expiresAt)
                  ? "expiry"
                  : undefined;
  if (mismatch) {
    throw new LocalRelayConflictError(`ingress_download_capability_${mismatch}_mismatch`);
  }
}

function assertCapabilityFresh(
  capability: ReturnType<(typeof IngressDownloadCapabilitySchema)["parse"]>,
  now: Date,
): void {
  const expiresAt = Date.parse(capability.expiresAt);
  if (expiresAt <= now.getTime() + 2_000) {
    throw new LocalRelayConflictError("ingress_download_reauthorization_required");
  }
  if (expiresAt > now.getTime() + 125_000) {
    throw new LocalRelayConflictError("ingress_download_capability_lifetime_invalid");
  }
}

export async function downloadExactIngressBody(input: {
  capability: ReturnType<(typeof IngressDownloadCapabilitySchema)["parse"]>;
  fetchImplementation: typeof fetch;
  now: Date;
}): Promise<Uint8Array> {
  const expectedBytes = input.capability.expectedBytes;
  if (expectedBytes > MAX_INGRESS_BYTES) {
    throw new LocalRelayConflictError("ingress_download_too_large");
  }
  const remainingMs = Date.parse(input.capability.expiresAt) - input.now.getTime();
  const response = await input.fetchImplementation(input.capability.url, {
    method: "GET",
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(Math.max(1_000, Math.min(remainingMs - 1_000, 30_000))),
    headers: {
      accept: input.capability.expectedMediaType,
      "cache-control": "no-store",
    },
  });
  if (!response.ok || !response.body) {
    throw new LocalRelayConflictError("ingress_download_rejected");
  }
  const encoding = response.headers.get("content-encoding");
  if (encoding && encoding.toLocaleLowerCase("en-US") !== "identity") {
    throw new LocalRelayConflictError("ingress_download_encoding_rejected");
  }
  const mediaType = response.headers.get("content-type");
  if (
    !mediaType ||
    normalizeMediaType(mediaType) !== normalizeMediaType(input.capability.expectedMediaType)
  ) {
    throw new LocalRelayConflictError("ingress_download_media_type_mismatch");
  }
  const declaredLength = response.headers.get("content-length");
  if (declaredLength !== null && Number(declaredLength) !== expectedBytes) {
    throw new LocalRelayConflictError("ingress_download_byte_count_mismatch");
  }

  const bytes = new Uint8Array(expectedBytes);
  const reader = response.body.getReader();
  let offset = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    if (offset + chunk.value.byteLength > expectedBytes) {
      await reader.cancel("bounded ingress byte limit exceeded");
      throw new LocalRelayConflictError("ingress_download_byte_count_mismatch");
    }
    bytes.set(chunk.value, offset);
    offset += chunk.value.byteLength;
  }
  if (offset !== expectedBytes) {
    throw new LocalRelayConflictError("ingress_download_byte_count_mismatch");
  }
  if (sha256Hex(bytes) !== input.capability.expectedSha256) {
    throw new LocalRelayConflictError("ingress_download_checksum_mismatch");
  }
  return bytes;
}

function normalizeMediaType(value: string): string {
  return value.split(";", 1)[0]!.trim().toLocaleLowerCase("en-US");
}

function boundedIdempotencyKey(value: string): string {
  return value.length <= 200 ? value : `ingress:${sha256Hex(value)}`;
}

function ingressIdempotencyKey(jobId: string, uploadId: string, generation: number): string {
  const base = `ingress:${jobId}:${uploadId}`;
  return boundedIdempotencyKey(generation === 1 ? base : `${base}:g${generation}`);
}
