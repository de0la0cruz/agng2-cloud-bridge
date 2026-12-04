import { rm } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";

import { Queue, type Job, type JobType } from "bullmq";

import {
  PseudonymousLocalDeletionRepositoryError,
  type PseudonymousLocalDeletionIdentity,
  type PseudonymousLocalDeletionInventory,
  type PseudonymousLocalDeletionRepository,
} from "@agng/db";
import {
  LocalDeletionAcknowledgementSchema,
  PseudonymousLocalDeletionCommandSchema,
  canonicalizeJson,
  sha256Hex,
} from "@agng/cloud-contracts";
import { QUEUE_NAMES } from "@agng/shared";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const JOB_TYPES: JobType[] = [
  "active",
  "wait",
  "waiting",
  "waiting-children",
  "delayed",
  "prioritized",
  "paused",
  "repeat",
  "completed",
  "failed",
];

type PseudonymousLocalDeletionCommand = ReturnType<
  typeof PseudonymousLocalDeletionCommandSchema.parse
>;

export interface PseudonymousTenantQueueEraser {
  /** Resolves only when no target job is active and every discoverable target reference is gone. */
  eraseTenant(input: {
    memberTenantId: string;
    expectedQueueJobIds: readonly string[];
  }): Promise<{ erasedQueueJobIds: readonly string[] }>;
}

export interface PseudonymousLocalStorageEraser {
  eraseMember(input: {
    memberTenantId: string;
    privateStorageLocators: readonly string[];
    normalizedStorageLocators: readonly string[];
    ownerExportIds: readonly string[];
  }): Promise<void>;
}

export interface PseudonymousProviderResourceEraser {
  deleteHostedDocument(
    vectorStoreId: string,
    openaiFileId: string,
    signal?: AbortSignal,
  ): Promise<void>;
  deleteVectorStore(vectorStoreId: string, signal?: AbortSignal): Promise<void>;
}

export interface PseudonymousLocalDeletionAdapter {
  delete(
    command: unknown,
    signal?: AbortSignal,
  ): Promise<{ commandSha256: string; acknowledgementSha256: string }>;
}

/**
 * Quiesces the exact member tenant, deletes external resources idempotently, and commits a
 * tombstone/workspace swap only if the body-free database inventory has not changed. It returns
 * only hashes; the full acknowledgement exists transiently solely to derive its checksum.
 */
export function createPseudonymousLocalDeletionAdapter(input: {
  ownerTenantId: string;
  repository: PseudonymousLocalDeletionRepository;
  queue: PseudonymousTenantQueueEraser;
  storage: PseudonymousLocalStorageEraser;
  provider: PseudonymousProviderResourceEraser;
  now?: () => Date;
}): PseudonymousLocalDeletionAdapter {
  assertUuid(input.ownerTenantId, "owner tenant ID");
  const now = input.now ?? (() => new Date());
  return {
    async delete(commandInput, signal) {
      const command = PseudonymousLocalDeletionCommandSchema.parse(commandInput);
      const atStart = now();
      assertFiniteDate(atStart, "deletion start time");
      if (Date.parse(command.expiresAt) <= atStart.getTime()) {
        throw new PseudonymousLocalDeletionError("local_deletion_command_expired");
      }
      const identity = deletionIdentity(input.ownerTenantId, command);
      const tombstoneIdentitySha256 = tombstoneIdentity(identity);
      const tombstone = tombstoneWorkspace(identity, tombstoneIdentitySha256);
      let prepared = false;
      let failurePhase: "local" | "storage" | "identity" | "tombstone" = "identity";
      try {
        const preparation = await input.repository.prepare({
          ...identity,
          requestedAt: new Date(command.requestedAt),
          tombstoneIdentitySha256,
        });
        prepared = true;
        if (preparation.status === "completed") {
          if (!preparation.acknowledgementSha256) {
            throw new PseudonymousLocalDeletionError("local_deletion_receipt_incomplete");
          }
          return {
            commandSha256: command.commandSha256,
            acknowledgementSha256: preparation.acknowledgementSha256,
          };
        }
        const memberTenantId = preparation.memberTenantId;
        if (!memberTenantId || memberTenantId === input.ownerTenantId) {
          throw new PseudonymousLocalDeletionError("local_deletion_owner_tenant_forbidden");
        }
        signal?.throwIfAborted();
        failurePhase = "local";
        const firstQueuePass = await input.queue.eraseTenant({
          memberTenantId,
          expectedQueueJobIds: preparation.queueJobIds ?? [],
        });

        const inventory = await input.repository.inventory(identity);
        if (
          inventory.ownerTenantId !== input.ownerTenantId ||
          inventory.memberTenantId !== memberTenantId
        ) {
          throw new PseudonymousLocalDeletionError("local_deletion_inventory_scope_mismatch");
        }
        failurePhase = "storage";
        await eraseProviderResources(input.provider, inventory, signal);
        signal?.throwIfAborted();
        await input.storage.eraseMember({
          memberTenantId,
          privateStorageLocators: inventory.privateStorageLocators,
          normalizedStorageLocators: inventory.normalizedStorageLocators,
          ownerExportIds: inventory.ownerExportIds,
        });

        signal?.throwIfAborted();
        failurePhase = "local";
        const finalQueuePass = await input.queue.eraseTenant({
          memberTenantId,
          expectedQueueJobIds: inventory.queueJobIds,
        });
        const erasedQueueJobIds = sorted([
          ...firstQueuePass.erasedQueueJobIds,
          ...finalQueuePass.erasedQueueJobIds,
        ]);
        const acknowledgedAt = now();
        assertFiniteDate(acknowledgedAt, "deletion acknowledgement time");
        const inventoryChecksum = deletionInventoryChecksum(inventory, erasedQueueJobIds);
        const acknowledgement = LocalDeletionAcknowledgementSchema.parse({
          protocolVersion: command.protocolVersion,
          operation: "acknowledge_local_member_deletion",
          deletionId: command.deletionId,
          internalMemberId: command.internalMemberId,
          idempotencyKey: command.idempotencyKey,
          deletedCounts: {
            sources: inventory.sourceIds.length,
            normalizedObjects: inventory.normalizedObjectIds.length,
            conversations: inventory.conversationIds.length,
            artifacts: inventory.artifactIds.length,
            memories: 0,
            providerMappings: inventory.providerFiles.length + inventory.providerStores.length,
          },
          inventoryChecksum,
          acknowledgedAt: acknowledgedAt.toISOString(),
        });
        const acknowledgementSha256 = sha256Hex(canonicalizeJson(acknowledgement));

        failurePhase = "tombstone";
        const finalized = await input.repository.finalize({
          ...identity,
          expectedMemberTenantId: memberTenantId,
          expectedDatabaseInventorySha256: inventory.databaseInventorySha256,
          acknowledgementSha256,
          tombstoneIdentitySha256,
          tombstoneWorkspaceId: tombstone.id,
          tombstoneWorkspaceSlug: tombstone.slug,
        });
        return {
          commandSha256: command.commandSha256,
          acknowledgementSha256: finalized.acknowledgementSha256,
        };
      } catch (error) {
        if (prepared) {
          await input.repository
            .recordFailure({
              ...identity,
              phase: failurePhase,
              safeCode: safeDeletionCode(error),
            })
            .catch(() => undefined);
        }
        throw error;
      }
    },
  };
}

/** Deletes the complete exact tenant subtrees, including orphan files not represented in SQL. */
export function createPseudonymousLocalFilesystemEraser(
  normalizedStorageDirectory = process.env.NORMALIZED_STORAGE_DIR ?? resolve("data", "normalized"),
  ownerExportDirectory = process.env.CLOUD_BRIDGE_OWNER_EXPORT_DIR ??
    resolve("data", "owner-exports"),
): PseudonymousLocalStorageEraser {
  const root = resolve(normalizedStorageDirectory);
  const ownerExportRoot = resolve(ownerExportDirectory);
  return {
    async eraseMember(input) {
      assertUuid(input.memberTenantId, "member tenant ID");
      assertLocatorScopes(input);
      const targets = [
        resolve(root, input.memberTenantId),
        resolve(root, "cloud-member-private", "ingress", input.memberTenantId),
        resolve(root, "cloud-member-private", "artifacts", input.memberTenantId),
        resolve(root, "cloud-member-private", "recovery", input.memberTenantId),
      ];
      for (const target of targets) {
        assertContained(root, target);
        await rm(target, { recursive: true, force: true });
      }
      for (const exportId of input.ownerExportIds) {
        assertUuid(exportId, "owner export ID");
        const target = resolve(ownerExportRoot, `${exportId}.json`);
        assertContained(ownerExportRoot, target);
        await rm(target, { force: true });
        await rm(`${target}.pending`, { force: true });
      }
    },
  };
}

/**
 * Removes all corpus-queue jobs whose parsed tenant is the exact member tenant, plus every exact
 * queue ID held by the mapping. Active work fails closed so the caller retries after it terminates.
 */
export function createBullMqPseudonymousTenantQueueEraser(input: {
  redisUrl: string;
}): PseudonymousTenantQueueEraser & { close(): Promise<void> } {
  const parsed = new URL(input.redisUrl);
  if (parsed.protocol !== "redis:" && parsed.protocol !== "rediss:") {
    throw new TypeError("The local queue requires a redis or rediss URL.");
  }
  const queue = new Queue<Record<string, unknown>>(QUEUE_NAMES.corpus, {
    connection: { url: input.redisUrl, maxRetriesPerRequest: 1 },
  });
  let closed = false;
  return {
    async eraseTenant(erasure) {
      if (closed) throw new PseudonymousLocalDeletionError("local_deletion_queue_closed");
      assertUuid(erasure.memberTenantId, "member tenant ID");
      const expectedIds = new Set(erasure.expectedQueueJobIds);
      const listed = await queue.getJobs(JOB_TYPES, 0, -1, true);
      const exact = await Promise.all([...expectedIds].map(async (id) => queue.getJob(id)));
      const jobs = uniqueJobs([...listed, ...exact.filter(isJob)]);
      for (const job of jobs) {
        if (job.id && expectedIds.has(job.id) && jobTenantId(job) !== erasure.memberTenantId) {
          throw new PseudonymousLocalDeletionError("local_deletion_queue_scope_mismatch");
        }
      }
      const targets = jobs.filter(
        (job) =>
          (job.id !== undefined && expectedIds.has(job.id)) ||
          jobTenantId(job) === erasure.memberTenantId,
      );
      const states = await Promise.all(
        targets.map(async (job) => ({ job, state: await job.getState() })),
      );
      if (states.some(({ state }) => state === "active")) {
        throw new PseudonymousLocalDeletionError("local_deletion_jobs_active");
      }
      const erasedQueueJobIds: string[] = [];
      for (const { job } of states) {
        try {
          await job.remove();
          if (job.id) erasedQueueJobIds.push(job.id);
        } catch (error) {
          if ((await job.getState().catch(() => "unknown")) === "active") {
            throw new PseudonymousLocalDeletionError("local_deletion_jobs_active");
          }
          throw error;
        }
      }
      const remaining = await queue.getJobs(JOB_TYPES, 0, -1, true);
      if (
        remaining.some(
          (job) =>
            (job.id !== undefined && expectedIds.has(job.id)) ||
            jobTenantId(job) === erasure.memberTenantId,
        )
      ) {
        throw new PseudonymousLocalDeletionError("local_deletion_queue_not_quiescent");
      }
      return { erasedQueueJobIds: sorted(erasedQueueJobIds) };
    },
    async close() {
      if (closed) return;
      closed = true;
      await queue.close();
    },
  };
}

async function eraseProviderResources(
  provider: PseudonymousProviderResourceEraser,
  inventory: PseudonymousLocalDeletionInventory,
  signal?: AbortSignal,
): Promise<void> {
  const files = new Map(
    inventory.providerFiles.map((file) => [
      `${file.openaiVectorStoreId}\u0000${file.openaiFileId}`,
      file,
    ]),
  );
  for (const file of files.values()) {
    signal?.throwIfAborted();
    if (
      file.status !== "deleted" &&
      !isPendingRemoteId(file.openaiVectorStoreId) &&
      !isPendingRemoteId(file.openaiFileId)
    ) {
      await provider.deleteHostedDocument(file.openaiVectorStoreId, file.openaiFileId, signal);
    }
  }
  const stores = new Map(
    inventory.providerStores.map((store) => [store.openaiVectorStoreId, store]),
  );
  for (const store of stores.values()) {
    signal?.throwIfAborted();
    if (store.status !== "deleted" && !isPendingRemoteId(store.openaiVectorStoreId)) {
      await provider.deleteVectorStore(store.openaiVectorStoreId, signal);
    }
  }
}

function deletionIdentity(
  ownerTenantId: string,
  command: PseudonymousLocalDeletionCommand,
): PseudonymousLocalDeletionIdentity {
  return {
    ownerTenantId,
    internalMemberId: command.internalMemberId,
    deletionId: command.deletionId,
    idempotencyKey: command.idempotencyKey,
    commandSha256: command.commandSha256,
  };
}

function tombstoneIdentity(identity: PseudonymousLocalDeletionIdentity): string {
  return sha256Hex(
    canonicalizeJson({
      domain: "agng-local-member-deletion-tombstone-v1",
      ownerTenantId: identity.ownerTenantId,
      internalMemberId: identity.internalMemberId,
      deletionId: identity.deletionId,
      commandSha256: identity.commandSha256,
    }),
  );
}

export function tombstoneWorkspace(
  identity: PseudonymousLocalDeletionIdentity,
  tombstoneIdentitySha256 = tombstoneIdentity(identity),
): { id: string; slug: string } {
  const workspaceHash = sha256Hex(
    `agng-local-member-deletion-workspace-v1:${tombstoneIdentitySha256}`,
  );
  const uuidHex = workspaceHash.slice(0, 32).split("");
  uuidHex[12] = "8";
  uuidHex[16] = "a";
  const value = uuidHex.join("");
  return {
    id: `${value.slice(0, 8)}-${value.slice(8, 12)}-${value.slice(12, 16)}-${value.slice(16, 20)}-${value.slice(20)}`,
    slug: `deleted-cloud-member-${workspaceHash.slice(0, 32)}`,
  };
}

function deletionInventoryChecksum(
  inventory: PseudonymousLocalDeletionInventory,
  erasedQueueJobIds: readonly string[],
): string {
  const entries = [
    `database:${inventory.databaseInventorySha256}`,
    ...inventory.databaseRowIds.map((id) => `row:${id}`),
    ...inventory.privateStorageLocators.map((locator) => `private:${locator}`),
    ...inventory.normalizedStorageLocators.map((locator) => `normalized:${locator}`),
    ...inventory.ownerExportIds.map((exportId) => `owner-export:${exportId}`),
    ...inventory.providerFiles.map(
      (file) =>
        `provider-file:${file.mappingId}:${file.openaiVectorStoreId}:${file.openaiFileId}:${file.status}`,
    ),
    ...inventory.providerStores.map(
      (store) => `provider-store:${store.mappingId}:${store.openaiVectorStoreId}:${store.status}`,
    ),
    ...inventory.queueJobIds.map((id) => `queue-recorded:${id}`),
    ...erasedQueueJobIds.map((id) => `queue-erased:${id}`),
  ];
  return sha256Hex(canonicalizeJson(sorted(entries.map((entry) => sha256Hex(entry)))));
}

function assertLocatorScopes(input: {
  memberTenantId: string;
  privateStorageLocators: readonly string[];
  normalizedStorageLocators: readonly string[];
}): void {
  const ingressPrefix = `local-cloud-private:v1/ingress/${input.memberTenantId}/`;
  const artifactPrefix = `local-cloud-private:v1/artifacts/${input.memberTenantId}/`;
  if (
    input.privateStorageLocators.some(
      (locator) => !locator.startsWith(ingressPrefix) && !locator.startsWith(artifactPrefix),
    ) ||
    input.normalizedStorageLocators.some(
      (locator) => !locator.startsWith(`local-normalized:v1/${input.memberTenantId}/`),
    )
  ) {
    throw new PseudonymousLocalDeletionError("local_deletion_storage_scope_mismatch");
  }
}

function assertContained(root: string, target: string): void {
  const traversal = relative(root, target);
  if (
    !traversal ||
    traversal === ".." ||
    traversal.startsWith(`..${sep}`) ||
    traversal.startsWith(sep)
  ) {
    throw new PseudonymousLocalDeletionError("local_deletion_storage_escape");
  }
}

function jobTenantId(job: Job<Record<string, unknown>>): string | undefined {
  return typeof job.data.tenantId === "string" ? job.data.tenantId : undefined;
}

function uniqueJobs(jobs: readonly Job<Record<string, unknown>>[]): Job<Record<string, unknown>>[] {
  const byId = new Map<string, Job<Record<string, unknown>>>();
  for (const job of jobs) {
    if (job.id) byId.set(job.id, job);
  }
  return [...byId.values()];
}

function isJob(
  value: Job<Record<string, unknown>> | undefined,
): value is Job<Record<string, unknown>> {
  return value !== undefined;
}

function isPendingRemoteId(value: string): boolean {
  return value.startsWith("pending:");
}

function safeDeletionCode(error: unknown): string {
  if (
    error instanceof PseudonymousLocalDeletionError ||
    error instanceof PseudonymousLocalDeletionRepositoryError
  ) {
    return error.safeCode;
  }
  if (error instanceof Error && error.name === "AbortError") return "local_deletion_cancelled";
  return "local_deletion_failed";
}

function sorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort((left, right) => left.localeCompare(right));
}

function assertUuid(value: string, label: string): void {
  if (!UUID.test(value)) throw new TypeError(`${label} must be a UUID.`);
}

function assertFiniteDate(value: Date, label: string): void {
  if (!Number.isFinite(value.getTime())) throw new TypeError(`${label} must be finite.`);
}

export class PseudonymousLocalDeletionError extends Error {
  constructor(readonly safeCode: string) {
    super(`Pseudonymous local deletion failed (${safeCode}).`);
    this.name = "PseudonymousLocalDeletionError";
  }
}
