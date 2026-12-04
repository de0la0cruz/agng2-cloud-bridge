import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  PseudonymousLocalDeletionRepositoryError,
  type PseudonymousLocalDeletionIdentity,
  type PseudonymousLocalDeletionInventory,
  type PseudonymousLocalDeletionRepository,
} from "@agng/db";

import {
  PseudonymousLocalDeletionError,
  createPseudonymousLocalDeletionAdapter,
  createPseudonymousLocalFilesystemEraser,
  tombstoneWorkspace,
  type PseudonymousLocalStorageEraser,
  type PseudonymousProviderResourceEraser,
  type PseudonymousTenantQueueEraser,
} from "../src/pseudonymous-local-deletion.js";

const OWNER = "123e4567-e89b-42d3-a456-426614174001";
const MEMBER = "123e4567-e89b-42d3-a456-426614174002";
const OTHER = "123e4567-e89b-42d3-a456-426614174003";
const INTERNAL_MEMBER = "123e4567-e89b-42d3-a456-426614174004";
const DELETION = "123e4567-e89b-42d3-a456-426614174005";
const MAPPING = "123e4567-e89b-42d3-a456-426614174006";
const UPLOAD = "123e4567-e89b-42d3-a456-426614174007";
const JOB = "123e4567-e89b-42d3-a456-426614174008";
const OWNER_EXPORT = "123e4567-e89b-42d3-a456-426614174013";
const NOW = new Date("2026-07-16T12:00:00.000Z");
const COMMAND_SHA = "a".repeat(64);

describe("pseudonymous local deletion adapter", () => {
  it("quiesces twice, erases provider/storage state, commits last, and returns hashes only", async () => {
    const harness = createHarness();
    const result = await harness.adapter.delete(command());

    expect(Object.keys(result).sort()).toEqual(["acknowledgementSha256", "commandSha256"]);
    expect(result.commandSha256).toBe(COMMAND_SHA);
    expect(result.acknowledgementSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(JSON.stringify(result)).not.toContain(MEMBER);
    expect(harness.events).toEqual([
      "prepare",
      "queue:1",
      "inventory",
      "provider:file:vs-member:file-member",
      "provider:store:vs-member",
      "storage",
      "queue:2",
      "finalize",
    ]);
    expect(harness.finalizeInput?.expectedMemberTenantId).toBe(MEMBER);
    expect(harness.finalizeInput?.expectedDatabaseInventorySha256).toBe("c".repeat(64));
    expect(harness.failureInputs).toEqual([]);
  });

  it("refuses an owner-tenant target before any queue, provider, storage, or finalization", async () => {
    const harness = createHarness({ preparedMemberTenantId: OWNER });
    await expect(harness.adapter.delete(command())).rejects.toMatchObject({
      safeCode: "local_deletion_owner_tenant_forbidden",
    });
    expect(harness.events).toEqual(["prepare", "record-failure:identity"]);
  });

  it("fails closed on a shared-workspace repository guard before destructive side effects", async () => {
    const harness = createHarness({ prepareError: "local_deletion_workspace_shared" });
    await expect(harness.adapter.delete(command())).rejects.toMatchObject({
      safeCode: "local_deletion_workspace_shared",
    });
    expect(harness.events).toEqual(["prepare"]);
  });

  it("does not acknowledge an inventory race after cleanup", async () => {
    const harness = createHarness({ finalizeError: "local_deletion_inventory_changed" });
    await expect(harness.adapter.delete(command())).rejects.toMatchObject({
      safeCode: "local_deletion_inventory_changed",
    });
    expect(harness.events.at(-1)).toBe("record-failure:tombstone");
    expect(harness.failureInputs[0]?.safeCode).toBe("local_deletion_inventory_changed");
    expect(harness.completedAcknowledgement()).toBeUndefined();
  });

  it("stops before provider, storage, and tombstone work when the locked inventory recheck sees provider execution", async () => {
    const harness = createHarness({
      inventoryError: "local_deletion_provider_execution_unreconciled",
    });
    await expect(harness.adapter.delete(command())).rejects.toMatchObject({
      safeCode: "local_deletion_provider_execution_unreconciled",
    });
    expect(harness.events).toEqual(["prepare", "queue:1", "inventory", "record-failure:local"]);
    expect(harness.finalizeInput).toBeUndefined();
  });

  it("replays a completed receipt without resurrecting or re-erasing resources", async () => {
    const harness = createHarness();
    const first = await harness.adapter.delete(command());
    const destructiveEvents = harness.events.length;
    const second = await harness.adapter.delete(command());

    expect(second).toEqual(first);
    expect(harness.events.slice(destructiveEvents)).toEqual(["prepare"]);
    expect(harness.resourceGeneration()).toBe(0);
  });

  it("does not cross the cleanup barrier while a member job is active", async () => {
    const harness = createHarness({ activeQueue: true });
    await expect(harness.adapter.delete(command())).rejects.toMatchObject({
      safeCode: "local_deletion_jobs_active",
    });
    expect(harness.events).toEqual(["prepare", "queue:1", "record-failure:local"]);
    expect(harness.finalizeInput).toBeUndefined();
  });
});

describe("pseudonymous filesystem deletion", () => {
  it("removes only the exact mapped member subtrees and is idempotent", async () => {
    const root = await mkdtemp(join(tmpdir(), "agng-local-deletion-"));
    const ownerExportRoot = join(root, "owner-exports");
    try {
      for (const tenantId of [OWNER, MEMBER, OTHER]) {
        await write(root, tenantId, "normalized.md", tenantId);
        await write(root, "cloud-member-private", "ingress", tenantId, "raw.bin", tenantId);
        await write(root, "cloud-member-private", "artifacts", tenantId, "result.md", tenantId);
        await write(root, "cloud-member-private", "recovery", tenantId, "cleanup.json", tenantId);
      }
      await write(ownerExportRoot, `${OWNER_EXPORT}.json`, MEMBER);
      await write(ownerExportRoot, `${OWNER_EXPORT}.json.pending`, MEMBER);
      await write(ownerExportRoot, `${OTHER}.json`, OTHER);
      const eraser = createPseudonymousLocalFilesystemEraser(root, ownerExportRoot);
      const erasure = {
        memberTenantId: MEMBER,
        privateStorageLocators: [
          `local-cloud-private:v1/ingress/${MEMBER}/${UPLOAD}/${"d".repeat(64)}.bin`,
          `local-cloud-private:v1/artifacts/${MEMBER}/${JOB}/result-${"e".repeat(64)}.md`,
        ],
        normalizedStorageLocators: [`local-normalized:v1/${MEMBER}/${UPLOAD}/${"f".repeat(64)}.md`],
        ownerExportIds: [OWNER_EXPORT],
      };
      await eraser.eraseMember(erasure);
      await eraser.eraseMember(erasure);

      await expect(access(join(root, MEMBER))).rejects.toMatchObject({ code: "ENOENT" });
      await expect(
        access(join(root, "cloud-member-private", "ingress", MEMBER)),
      ).rejects.toMatchObject({ code: "ENOENT" });
      await expect(
        access(join(root, "cloud-member-private", "recovery", MEMBER)),
      ).rejects.toMatchObject({ code: "ENOENT" });
      expect(await readFile(join(root, OWNER, "normalized.md"), "utf8")).toBe(OWNER);
      expect(await readFile(join(root, OTHER, "normalized.md"), "utf8")).toBe(OTHER);
      expect(
        await readFile(join(root, "cloud-member-private", "artifacts", OWNER, "result.md"), "utf8"),
      ).toBe(OWNER);
      await expect(access(join(ownerExportRoot, `${OWNER_EXPORT}.json`))).rejects.toMatchObject({
        code: "ENOENT",
      });
      await expect(
        access(join(ownerExportRoot, `${OWNER_EXPORT}.json.pending`)),
      ).rejects.toMatchObject({ code: "ENOENT" });
      expect(await readFile(join(ownerExportRoot, `${OTHER}.json`), "utf8")).toBe(OTHER);
      expect(
        await readFile(
          join(root, "cloud-member-private", "recovery", OWNER, "cleanup.json"),
          "utf8",
        ),
      ).toBe(OWNER);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects a cross-member locator without deleting either tenant", async () => {
    const root = await mkdtemp(join(tmpdir(), "agng-local-deletion-scope-"));
    try {
      await write(root, MEMBER, "normalized.md", MEMBER);
      await write(root, OTHER, "normalized.md", OTHER);
      const eraser = createPseudonymousLocalFilesystemEraser(root);
      await expect(
        eraser.eraseMember({
          memberTenantId: MEMBER,
          privateStorageLocators: [],
          normalizedStorageLocators: [
            `local-normalized:v1/${OTHER}/${UPLOAD}/${"f".repeat(64)}.md`,
          ],
          ownerExportIds: [],
        }),
      ).rejects.toMatchObject({ safeCode: "local_deletion_storage_scope_mismatch" });
      expect(await readFile(join(root, MEMBER, "normalized.md"), "utf8")).toBe(MEMBER);
      expect(await readFile(join(root, OTHER, "normalized.md"), "utf8")).toBe(OTHER);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("pseudonymous tombstone identity", () => {
  it("is deterministic, pseudonymous, valid, and distinct from owner/member workspaces", () => {
    const identity = identityInput();
    const first = tombstoneWorkspace(identity);
    const second = tombstoneWorkspace(identity);
    expect(first).toEqual(second);
    expect(first.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/u);
    expect(first.id).not.toBe(OWNER);
    expect(first.id).not.toBe(MEMBER);
    expect(first.slug).not.toContain(INTERNAL_MEMBER);
    expect(first.slug).not.toContain(MEMBER);
  });
});

function createHarness(
  options: {
    preparedMemberTenantId?: string;
    prepareError?: string;
    inventoryError?: string;
    finalizeError?: string;
    activeQueue?: boolean;
  } = {},
) {
  const events: string[] = [];
  const failureInputs: Array<
    PseudonymousLocalDeletionIdentity & {
      phase: "local" | "storage" | "identity" | "tombstone";
      safeCode: string;
    }
  > = [];
  let completedAcknowledgement: string | undefined;
  let queuePass = 0;
  const generatedResources = 0;
  let finalizeInput:
    | (PseudonymousLocalDeletionIdentity & {
        expectedMemberTenantId: string;
        expectedDatabaseInventorySha256: string;
        acknowledgementSha256: string;
        tombstoneIdentitySha256: string;
        tombstoneWorkspaceId: string;
        tombstoneWorkspaceSlug: string;
      })
    | undefined;
  const repository: PseudonymousLocalDeletionRepository = {
    async prepare() {
      events.push("prepare");
      if (options.prepareError) {
        throw new PseudonymousLocalDeletionRepositoryError(options.prepareError);
      }
      if (completedAcknowledgement) {
        return {
          status: "completed",
          acknowledgementSha256: completedAcknowledgement,
        };
      }
      return {
        status: "pending",
        memberTenantId: options.preparedMemberTenantId ?? MEMBER,
        queueJobIds: ["queue-member"],
      };
    },
    async inventory() {
      events.push("inventory");
      if (options.inventoryError) {
        throw new PseudonymousLocalDeletionRepositoryError(options.inventoryError);
      }
      return inventory();
    },
    async finalize(value) {
      events.push("finalize");
      finalizeInput = value;
      if (options.finalizeError) {
        throw new PseudonymousLocalDeletionRepositoryError(options.finalizeError);
      }
      completedAcknowledgement = value.acknowledgementSha256;
      return { acknowledgementSha256: value.acknowledgementSha256 };
    },
    async recordFailure(value) {
      failureInputs.push(value);
      events.push(`record-failure:${value.phase}`);
    },
  };
  const queue: PseudonymousTenantQueueEraser = {
    async eraseTenant() {
      queuePass += 1;
      events.push(`queue:${queuePass}`);
      if (options.activeQueue) {
        throw new PseudonymousLocalDeletionError("local_deletion_jobs_active");
      }
      return { erasedQueueJobIds: queuePass === 1 ? ["queue-member"] : [] };
    },
  };
  const storage: PseudonymousLocalStorageEraser = {
    async eraseMember() {
      events.push("storage");
    },
  };
  const provider: PseudonymousProviderResourceEraser = {
    async deleteHostedDocument(vectorStoreId, openaiFileId) {
      events.push(`provider:file:${vectorStoreId}:${openaiFileId}`);
    },
    async deleteVectorStore(vectorStoreId) {
      events.push(`provider:store:${vectorStoreId}`);
    },
  };
  return {
    adapter: createPseudonymousLocalDeletionAdapter({
      ownerTenantId: OWNER,
      repository,
      queue,
      storage,
      provider,
      now: () => new Date(NOW),
    }),
    events,
    failureInputs,
    get finalizeInput() {
      return finalizeInput;
    },
    completedAcknowledgement: () => completedAcknowledgement,
    resourceGeneration: () => generatedResources,
  };
}

function command() {
  return {
    commandVersion: "agng-local-deletion-command-v1",
    protocolVersion: "1.0.0",
    operation: "delete_local_member_data",
    deletionId: DELETION,
    internalMemberId: INTERNAL_MEMBER,
    idempotencyKey: "delete-member-0001",
    eventSequence: 1,
    commandSha256: COMMAND_SHA,
    requestedAt: "2026-07-16T11:00:00.000Z",
    expiresAt: "2026-07-17T11:00:00.000Z",
  } as const;
}

function identityInput(): PseudonymousLocalDeletionIdentity {
  return {
    ownerTenantId: OWNER,
    internalMemberId: INTERNAL_MEMBER,
    deletionId: DELETION,
    idempotencyKey: "delete-member-0001",
    commandSha256: COMMAND_SHA,
  };
}

function inventory(): PseudonymousLocalDeletionInventory {
  return {
    ownerTenantId: OWNER,
    memberTenantId: MEMBER,
    cloudMemberMappingId: MAPPING,
    databaseInventorySha256: "c".repeat(64),
    sourceIds: [`cloud_upload:${UPLOAD}`],
    documentVersionIds: [UPLOAD],
    normalizedObjectIds: [`cloud_upload_normalized:${UPLOAD}`],
    conversationIds: [],
    conversationMessageIds: [],
    artifactIds: ["cloud_local_result:123e4567-e89b-42d3-a456-426614174009"],
    cacheIds: [],
    providerFiles: [
      {
        mappingId: "123e4567-e89b-42d3-a456-426614174010",
        openaiFileId: "file-member",
        openaiVectorStoreId: "vs-member",
        status: "ready",
      },
    ],
    providerStores: [
      {
        mappingId: "123e4567-e89b-42d3-a456-426614174011",
        openaiVectorStoreId: "vs-member",
        status: "ready",
      },
    ],
    privateStorageLocators: [
      `local-cloud-private:v1/ingress/${MEMBER}/${UPLOAD}/${"d".repeat(64)}.bin`,
    ],
    normalizedStorageLocators: [`local-normalized:v1/${MEMBER}/${UPLOAD}/${"e".repeat(64)}.md`],
    ownerExportIds: [OWNER_EXPORT],
    queueJobIds: ["queue-member"],
    cloudJobIds: [JOB],
    databaseRowIds: ["cloud_job_mapping:123e4567-e89b-42d3-a456-426614174012"],
  };
}

async function write(...parts: string[]): Promise<void> {
  const contents = parts.pop();
  if (contents === undefined) throw new Error("contents missing");
  const path = join(...parts);
  await mkdir(path.slice(0, path.lastIndexOf("/")), { recursive: true });
  await writeFile(path, contents, "utf8");
}
