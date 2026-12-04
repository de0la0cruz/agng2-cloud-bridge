import { access, link, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  OwnerMemberExportRetrievalSchema,
  canonicalizeJson,
  sha256Hex,
  type OwnerControlCommand,
} from "@agng/cloud-contracts";
import { auditEvents, cloudOwnerMemberExports } from "@agng/db";
import { describe, expect, it } from "vitest";

import { cleanupOwnerMemberExports, persistOwnerMemberExport } from "../src/owner-export-store.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const commandId = "123e4567-e89b-42d3-a456-426614174001";
const exportId = "123e4567-e89b-42d3-a456-426614174002";
const memberId = "123e4567-e89b-42d3-a456-426614174003";

describe("owner-only local member export persistence", () => {
  it("writes exact 0600 canonical bytes and stores only bounded metadata idempotently", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-owner-export-"));
    const document = canonicalizeJson({
      exportVersion: "agng-member-export-v1",
      exportId,
      internalMemberId: memberId,
      generatedAt: "2026-07-16T16:00:00.000Z",
      profile: {
        displayName: "Member",
        locale: "en-US",
        timezone: "UTC",
        accessibilityPreferences: {},
      },
      settings: {
        conversationProjectionEnabled: false,
        memoryEnabled: false,
        defaultRetentionDays: 30,
        preferences: {},
      },
      policyAcceptance: {
        privacyVersionAccepted: "privacy-v1",
        termsVersionAccepted: "terms-v1",
        acceptedAt: "2026-07-16T15:00:00.000Z",
      },
      uploads: [],
      jobs: [],
      artifacts: [],
      namedMemory: [],
      deletionState: [],
      safeAuditHistory: [],
      localItemsDisclosure:
        "Canonical local-only request, source, and result bodies are unavailable while the owner station is offline.",
    });
    const retrieval = OwnerMemberExportRetrievalSchema.parse({
      resultVersion: "agng-owner-member-export-retrieval-v1",
      commandId,
      exportId,
      internalMemberId: memberId,
      state: "finalized",
      canonicalDocument: document,
      documentSha256: sha256Hex(document),
      documentBytes: Buffer.byteLength(document, "utf8"),
      recordCount: 4,
      rowVersion: 3,
      finalizedAt: "2026-07-16T16:01:00.000Z",
      retentionExpiresAt: "2026-07-23T16:01:00.000Z",
    });
    const command = {
      commandVersion: "agng-owner-command-v1",
      commandId,
      commandKind: "export_member_data",
      idempotencyKey: "owner-export-command-0001",
      commandSha256: "1".repeat(64),
      actorEvidenceSha256: "2".repeat(64),
      expectedBeforeSha256: "3".repeat(64),
      intendedAfterSha256: "4".repeat(64),
      reasonCode: "owner_requested_export",
      issuedAt: "2026-07-16T12:00:00.000Z",
      memberId,
      expectedRowVersion: 2,
      exportFormat: "agng-member-export-v1",
    } as Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
    const state: { row?: Record<string, unknown>; audit?: Record<string, unknown> } = {};
    const db = fakeDatabase(state);
    try {
      await expect(
        persistOwnerMemberExport({
          db: db as never,
          ownerTenantId: tenantId,
          directory,
          command,
          retrieval,
          now: new Date("2026-07-17T16:01:00.000Z"),
        }),
      ).resolves.toEqual({
        duplicate: false,
        localRelativePath: `owner-exports/${exportId}.json`,
      });
      const path = join(directory, `${exportId}.json`);
      expect(await readFile(path, "utf8")).toBe(document);
      expect((await stat(path)).mode & 0o777).toBe(0o600);
      expect(JSON.stringify(state.row)).not.toContain(document);
      expect(JSON.stringify(state.audit)).not.toContain(document);
      await expect(
        persistOwnerMemberExport({
          db: db as never,
          ownerTenantId: tenantId,
          directory,
          command,
          retrieval,
          now: new Date("2026-07-17T16:01:00.000Z"),
        }),
      ).resolves.toMatchObject({ duplicate: true });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects a deletion-pending member under lock and removes pre-transaction export bytes", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-owner-export-deletion-race-"));
    const { command, retrieval } = exportFixture();
    const state: { row?: Record<string, unknown>; audit?: Record<string, unknown> } = {};
    try {
      await expect(
        persistOwnerMemberExport({
          db: fakeDatabase(state, "deletion_pending") as never,
          ownerTenantId: tenantId,
          directory,
          command,
          retrieval,
          now: new Date("2026-07-17T16:01:00.000Z"),
        }),
      ).rejects.toThrow("Owner export target is unavailable");
      await expect(readdir(directory)).resolves.toEqual([]);
      expect(state.row).toBeUndefined();
      expect(state.audit).toBeUndefined();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("recovers a deterministic pending export left after file fsync but before publication", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-owner-export-pending-"));
    const bytes = Buffer.from('{"pending":true}\n', "utf8");
    const documentSha256 = sha256Hex(bytes);
    const target = join(directory, `${exportId}.json`);
    const rows = [
      exportMetadata({
        documentSha256,
        documentBytes: bytes.byteLength,
        retentionExpiresAt: new Date("2026-07-23T16:01:00.000Z"),
      }),
    ];
    try {
      await writeFile(`${target}.pending`, bytes, { mode: 0o600, flag: "wx" });
      const cleanupInput = {
        db: fakeCleanupDatabase(rows) as never,
        ownerTenantId: tenantId,
        directory,
        observedAt: new Date("2026-07-17T16:01:00.000Z"),
        limit: 10,
      };
      await expect(cleanupOwnerMemberExports(cleanupInput)).resolves.toEqual({
        removedFiles: 0,
        removedRows: 0,
        recoveredFiles: 1,
      });
      await expect(cleanupOwnerMemberExports(cleanupInput)).resolves.toEqual({
        removedFiles: 0,
        removedRows: 0,
        recoveredFiles: 0,
      });
      await expect(readFile(target)).resolves.toEqual(bytes);
      await expect(access(`${target}.pending`)).rejects.toMatchObject({ code: "ENOENT" });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("sweeps an unregistered final link and legacy temporary file after a pre-metadata crash", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-owner-export-orphan-"));
    const bytes = Buffer.from('{"orphan":true}\n', "utf8");
    const target = join(directory, `${exportId}.json`);
    const pending = `${target}.pending`;
    const legacy = join(directory, `.${exportId}.json.${commandId}.tmp`);
    try {
      await writeFile(pending, bytes, { mode: 0o600, flag: "wx" });
      await link(pending, target);
      await writeFile(legacy, bytes, { mode: 0o600, flag: "wx" });
      await expect(
        cleanupOwnerMemberExports({
          db: fakeCleanupDatabase([]) as never,
          ownerTenantId: tenantId,
          directory,
          observedAt: new Date("2026-07-17T16:01:00.000Z"),
          limit: 10,
        }),
      ).resolves.toEqual({ removedFiles: 3, removedRows: 0, recoveredFiles: 0 });
      await expect(readdir(directory)).resolves.toEqual([]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("removes expired exact bytes and their local registry row idempotently", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-owner-export-expired-"));
    const bytes = Buffer.from('{"expired":true}\n', "utf8");
    const target = join(directory, `${exportId}.json`);
    const rows = [
      exportMetadata({
        documentSha256: sha256Hex(bytes),
        documentBytes: bytes.byteLength,
        retentionExpiresAt: new Date("2026-07-17T16:00:00.000Z"),
      }),
    ];
    const db = fakeCleanupDatabase(rows);
    try {
      await writeFile(target, bytes, { mode: 0o600, flag: "wx" });
      const input = {
        db: db as never,
        ownerTenantId: tenantId,
        directory,
        observedAt: new Date("2026-07-17T16:01:00.000Z"),
        limit: 10,
      };
      await expect(cleanupOwnerMemberExports(input)).resolves.toEqual({
        removedFiles: 1,
        removedRows: 1,
        recoveredFiles: 0,
      });
      await expect(cleanupOwnerMemberExports(input)).resolves.toEqual({
        removedFiles: 0,
        removedRows: 0,
        recoveredFiles: 0,
      });
      expect(rows).toEqual([]);
      await expect(readdir(directory)).resolves.toEqual([]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

function fakeDatabase(
  state: { row?: Record<string, unknown>; audit?: Record<string, unknown> },
  accountStatus = "active",
) {
  const transaction = {
    select() {
      return {
        from() {
          return {
            where() {
              return {
                limit() {
                  return {
                    async for() {
                      return [{ id: memberId, accountStatus }];
                    },
                  };
                },
              };
            },
          };
        },
      };
    },
    query: {
      cloudOwnerMemberExports: {
        findFirst: async () => state.row,
      },
    },
    insert(table: unknown) {
      if (table === cloudOwnerMemberExports) {
        return {
          values(values: Record<string, unknown>) {
            return {
              onConflictDoNothing() {
                return {
                  async returning() {
                    state.row = { id: exportId, ...values };
                    return [state.row];
                  },
                };
              },
            };
          },
        };
      }
      if (table !== auditEvents) throw new Error("unexpected table");
      return {
        async values(values: Record<string, unknown>) {
          state.audit = values;
        },
      };
    },
  };
  return {
    transaction: async (callback: (tx: typeof transaction) => unknown) => callback(transaction),
  };
}

function exportFixture(): {
  command: Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
  retrieval: ReturnType<typeof OwnerMemberExportRetrievalSchema.parse>;
} {
  const canonicalDocument = canonicalizeJson({
    exportVersion: "agng-member-export-v1",
    exportId,
    internalMemberId: memberId,
    generatedAt: "2026-07-16T16:00:00.000Z",
    profile: {
      displayName: "Member",
      locale: "en-US",
      timezone: "UTC",
      accessibilityPreferences: {},
    },
    settings: {
      conversationProjectionEnabled: false,
      memoryEnabled: false,
      defaultRetentionDays: 30,
      preferences: {},
    },
    policyAcceptance: {
      privacyVersionAccepted: "privacy-v1",
      termsVersionAccepted: "terms-v1",
      acceptedAt: "2026-07-16T15:00:00.000Z",
    },
    uploads: [],
    jobs: [],
    artifacts: [],
    namedMemory: [],
    deletionState: [],
    safeAuditHistory: [],
    localItemsDisclosure:
      "Canonical local-only request, source, and result bodies are unavailable while the owner station is offline.",
  });
  return {
    command: {
      commandVersion: "agng-owner-command-v1",
      commandId,
      commandKind: "export_member_data",
      idempotencyKey: "owner-export-command-0001",
      commandSha256: "1".repeat(64),
      actorEvidenceSha256: "2".repeat(64),
      expectedBeforeSha256: "3".repeat(64),
      intendedAfterSha256: "4".repeat(64),
      reasonCode: "owner_requested_export",
      issuedAt: "2026-07-16T12:00:00.000Z",
      memberId,
      expectedRowVersion: 2,
      exportFormat: "agng-member-export-v1",
    },
    retrieval: OwnerMemberExportRetrievalSchema.parse({
      resultVersion: "agng-owner-member-export-retrieval-v1",
      commandId,
      exportId,
      internalMemberId: memberId,
      state: "finalized",
      canonicalDocument,
      documentSha256: sha256Hex(canonicalDocument),
      documentBytes: Buffer.byteLength(canonicalDocument, "utf8"),
      recordCount: 4,
      rowVersion: 3,
      finalizedAt: "2026-07-16T16:01:00.000Z",
      retentionExpiresAt: "2026-07-23T16:01:00.000Z",
    }),
  };
}

function exportMetadata(input: {
  documentSha256: string;
  documentBytes: number;
  retentionExpiresAt: Date;
}) {
  return {
    id: "123e4567-e89b-42d3-a456-426614174004",
    tenantId,
    commandId,
    exportId,
    internalMemberId: memberId,
    documentSha256: input.documentSha256,
    documentBytes: input.documentBytes,
    recordCount: 1,
    exportRowVersion: 3,
    localRelativePath: `owner-exports/${exportId}.json`,
    finalizedAt: new Date("2026-07-16T16:01:00.000Z"),
    retentionExpiresAt: input.retentionExpiresAt,
    retrievedAt: new Date("2026-07-16T16:02:00.000Z"),
    createdAt: new Date("2026-07-16T16:02:00.000Z"),
    updatedAt: new Date("2026-07-16T16:02:00.000Z"),
  };
}

function fakeCleanupDatabase(rows: ReturnType<typeof exportMetadata>[]) {
  return {
    query: {
      cloudOwnerMemberExports: {
        async findMany() {
          return rows.filter(
            (row) => row.retentionExpiresAt.getTime() <= Date.parse("2026-07-17T16:01:00.000Z"),
          );
        },
        async findFirst() {
          return rows[0];
        },
      },
    },
    delete(table: unknown) {
      if (table !== cloudOwnerMemberExports) throw new Error("unexpected cleanup table");
      return {
        where() {
          return {
            async returning() {
              const index = rows.findIndex(
                (row) => row.retentionExpiresAt.getTime() <= Date.parse("2026-07-17T16:01:00.000Z"),
              );
              if (index < 0) return [];
              const [removed] = rows.splice(index, 1);
              return [{ id: removed!.id }];
            },
          };
        },
      };
    },
  };
}
