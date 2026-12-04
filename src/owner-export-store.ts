import { constants } from "node:fs";
import { link, lstat, mkdir, open, readdir, unlink } from "node:fs/promises";
import { join } from "node:path";

import {
  OwnerMemberExportRetrievalSchema,
  sha256Hex,
  type OwnerControlCommand,
  type OwnerMemberExportRetrieval,
} from "@agng/cloud-contracts";
import {
  auditEvents,
  buildCloudMemberMappingCloudIdentityPredicate,
  cloudMemberMappings,
  cloudOwnerMemberExports,
  deleteExpiredCloudOwnerMemberExport,
  listExpiredCloudOwnerMemberExports,
  loadCloudOwnerMemberExportByExportId,
  type Database,
} from "@agng/db";

export async function persistOwnerMemberExport(input: {
  db: Database;
  ownerTenantId: string;
  directory: string;
  command: Extract<OwnerControlCommand, { commandKind: "export_member_data" }>;
  retrieval: OwnerMemberExportRetrieval;
  now?: Date;
}): Promise<{ duplicate: boolean; localRelativePath: string }> {
  const retrieval = OwnerMemberExportRetrievalSchema.parse(input.retrieval);
  if (
    retrieval.commandId !== input.command.commandId ||
    retrieval.internalMemberId !== input.command.memberId
  ) {
    throw new Error("Owner export retrieval does not match its signed local command.");
  }
  const bytes = Buffer.from(retrieval.canonicalDocument, "utf8");
  if (
    bytes.byteLength !== retrieval.documentBytes ||
    sha256Hex(bytes) !== retrieval.documentSha256
  ) {
    throw new Error("Owner export retrieval bytes failed local verification.");
  }
  const at = input.now ?? new Date();
  if (!Number.isFinite(at.getTime()) || Date.parse(retrieval.retentionExpiresAt) <= at.getTime()) {
    throw new Error("Expired owner export retrieval bytes must not be persisted locally.");
  }
  const fileName = `${retrieval.exportId}.json`;
  const localRelativePath = `owner-exports/${fileName}`;
  const fileCreated = await persistExactPrivateFile(
    input.directory,
    fileName,
    bytes,
    retrieval.documentSha256,
  );
  try {
    return await input.db.transaction(async (transaction) => {
      const [member] = await transaction
        .select({ id: cloudMemberMappings.id, accountStatus: cloudMemberMappings.accountStatus })
        .from(cloudMemberMappings)
        .where(
          buildCloudMemberMappingCloudIdentityPredicate(
            input.ownerTenantId,
            retrieval.internalMemberId,
          ),
        )
        .limit(1)
        .for("update");
      if (!member || ["deletion_pending", "deleted"].includes(member.accountStatus)) {
        throw new Error("Owner export target is unavailable for local persistence.");
      }
      const existing = await transaction.query.cloudOwnerMemberExports.findFirst({
        where: (table, operators) =>
          operators.and(
            operators.eq(table.tenantId, input.ownerTenantId),
            operators.or(
              operators.eq(table.commandId, retrieval.commandId),
              operators.eq(table.exportId, retrieval.exportId),
            ),
          ),
      });
      if (existing) {
        assertExistingExport(existing, retrieval, localRelativePath);
        return { duplicate: true, localRelativePath };
      }
      const [created] = await transaction
        .insert(cloudOwnerMemberExports)
        .values({
          tenantId: input.ownerTenantId,
          commandId: retrieval.commandId,
          exportId: retrieval.exportId,
          internalMemberId: retrieval.internalMemberId,
          documentSha256: retrieval.documentSha256,
          documentBytes: retrieval.documentBytes,
          recordCount: retrieval.recordCount,
          exportRowVersion: retrieval.rowVersion,
          localRelativePath,
          finalizedAt: new Date(retrieval.finalizedAt),
          retentionExpiresAt: new Date(retrieval.retentionExpiresAt),
          retrievedAt: at,
          createdAt: at,
          updatedAt: at,
        })
        .onConflictDoNothing()
        .returning();
      if (!created) throw new Error("Owner export metadata conflict must be retried.");
      await transaction.insert(auditEvents).values({
        tenantId: input.ownerTenantId,
        actorUserId: null,
        action: "cloud_owner_export.retrieved",
        resourceType: "owner_member_export",
        resourceId: retrieval.exportId,
        requestId: retrieval.commandId,
        details: {
          commandId: retrieval.commandId,
          exportId: retrieval.exportId,
          internalMemberId: retrieval.internalMemberId,
          documentSha256: retrieval.documentSha256,
          documentBytes: retrieval.documentBytes,
          recordCount: retrieval.recordCount,
          rowVersion: retrieval.rowVersion,
          retentionExpiresAt: retrieval.retentionExpiresAt,
          localRelativePath,
        },
      });
      return { duplicate: false, localRelativePath };
    });
  } catch (error) {
    if (fileCreated) await removeExactExportFiles(input.directory, retrieval.exportId);
    throw error;
  }
}

/**
 * Bounded, exact-ID retention sweep for the dedicated owner-only export directory. It is also the
 * recovery path for a process death after the final hard link but before the metadata transaction:
 * a final or pending file without an exact local registry row is removed on the next bridge cycle.
 */
export async function cleanupOwnerMemberExports(input: {
  db: Database;
  ownerTenantId: string;
  directory: string;
  observedAt: Date;
  limit: number;
}): Promise<{ removedFiles: number; removedRows: number; recoveredFiles: number }> {
  if (!Number.isFinite(input.observedAt.getTime())) {
    throw new TypeError("Owner export cleanup observation time must be finite.");
  }
  if (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 500) {
    throw new TypeError("Owner export cleanup limit must be between 1 and 500.");
  }
  await mkdir(input.directory, { recursive: true, mode: 0o700 });
  await assertPrivateDirectory(input.directory);
  let removedFiles = 0;
  let removedRows = 0;
  let recoveredFiles = 0;

  const expired = await listExpiredCloudOwnerMemberExports(
    input.db,
    input.ownerTenantId,
    input.observedAt,
    input.limit,
  );
  for (const row of expired) {
    assertExportMetadataPath(row.exportId, row.localRelativePath);
    removedFiles += await removeExactExportFiles(input.directory, row.exportId);
    if (
      await deleteExpiredCloudOwnerMemberExport(
        input.db,
        input.ownerTenantId,
        row.id,
        input.observedAt,
      )
    ) {
      removedRows += 1;
    }
  }

  const entries = (await readdir(input.directory)).sort();
  const exportIds: string[] = [];
  let examined = 0;
  for (const entry of entries) {
    if (examined >= input.limit) break;
    const legacy = /^\.([0-9a-f-]{36})\.json\.[0-9a-f-]{36}\.tmp$/u.exec(entry);
    if (legacy) {
      examined += 1;
      if (await removeExactPath(join(input.directory, entry))) removedFiles += 1;
      continue;
    }
    const current = /^([0-9a-f-]{36})\.json(?:\.pending)?$/u.exec(entry);
    if (current && !exportIds.includes(current[1]!)) {
      exportIds.push(current[1]!);
      examined += 1;
    }
  }
  for (const exportId of exportIds) {
    const row = await loadCloudOwnerMemberExportByExportId(input.db, input.ownerTenantId, exportId);
    if (!row) {
      removedFiles += await removeExactExportFiles(input.directory, exportId);
      continue;
    }
    assertExportMetadataPath(row.exportId, row.localRelativePath);
    if (row.retentionExpiresAt.getTime() <= input.observedAt.getTime()) {
      removedFiles += await removeExactExportFiles(input.directory, exportId);
      if (
        await deleteExpiredCloudOwnerMemberExport(
          input.db,
          input.ownerTenantId,
          row.id,
          input.observedAt,
        )
      ) {
        removedRows += 1;
      }
      continue;
    }
    const recovery = await recoverExactPrivateFile(
      input.directory,
      `${exportId}.json`,
      row.documentBytes,
      row.documentSha256,
    );
    if (recovery.recovered) {
      recoveredFiles += 1;
    }
  }
  if (removedFiles > 0) await syncDirectory(input.directory);
  return { removedFiles, removedRows, recoveredFiles };
}

async function persistExactPrivateFile(
  directory: string,
  fileName: string,
  bytes: Uint8Array,
  expectedSha256: string,
): Promise<boolean> {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await assertPrivateDirectory(directory);
  const target = join(directory, fileName);
  if (
    (await recoverExactPrivateFile(directory, fileName, bytes.byteLength, expectedSha256)).present
  ) {
    return false;
  }
  const temporary = `${target}.pending`;
  try {
    const handle = await open(
      temporary,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await syncDirectory(directory);
  } catch (error) {
    if (!isCode(error, "EEXIST")) throw error;
    if (
      (await recoverExactPrivateFile(directory, fileName, bytes.byteLength, expectedSha256)).present
    ) {
      return false;
    }
    throw new Error("Conflicting owner export pending file could not be recovered.");
  }
  const recovered = await recoverExactPrivateFile(
    directory,
    fileName,
    bytes.byteLength,
    expectedSha256,
  );
  if (!recovered.present) throw new Error("Owner export pending file was not published.");
  return true;
}

async function recoverExactPrivateFile(
  directory: string,
  fileName: string,
  expectedBytes: number,
  expectedSha256: string,
): Promise<{ present: boolean; recovered: boolean }> {
  const target = join(directory, fileName);
  const pending = `${target}.pending`;
  if (await fileExists(target)) {
    const removedPending = await removeExactPath(pending);
    if (removedPending) await syncDirectory(directory);
    await assertExactPrivateFile(target, expectedBytes, expectedSha256);
    return { present: true, recovered: removedPending };
  }
  if (!(await fileExists(pending))) return { present: false, recovered: false };
  try {
    await assertExactPrivateFile(pending, expectedBytes, expectedSha256);
  } catch (error) {
    await removeExactPath(pending);
    await syncDirectory(directory);
    throw error;
  }
  try {
    await link(pending, target);
    await syncDirectory(directory);
  } catch (error) {
    if (!isCode(error, "EEXIST")) throw error;
  }
  await removeExactPath(pending);
  await syncDirectory(directory);
  await assertExactPrivateFile(target, expectedBytes, expectedSha256);
  return { present: true, recovered: true };
}

async function removeExactExportFiles(directory: string, exportId: string): Promise<number> {
  if (!/^[0-9a-f-]{36}$/u.test(exportId)) throw new Error("Owner export ID is invalid.");
  const target = join(directory, `${exportId}.json`);
  let removed = 0;
  if (await removeExactPath(target)) removed += 1;
  if (await removeExactPath(`${target}.pending`)) removed += 1;
  if (removed > 0) await syncDirectory(directory);
  return removed;
}

async function removeExactPath(path: string): Promise<boolean> {
  try {
    await unlink(path);
    return true;
  } catch (error) {
    if (isCode(error, "ENOENT")) return false;
    throw error;
  }
}

async function syncDirectory(directory: string): Promise<void> {
  const directoryHandle = await open(directory, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    await directoryHandle.sync();
  } finally {
    await directoryHandle.close();
  }
}

function assertExportMetadataPath(exportId: string, localRelativePath: string): void {
  if (localRelativePath !== `owner-exports/${exportId}.json`) {
    throw new Error("The owner export registry contains an invalid local path.");
  }
}

async function assertPrivateDirectory(directory: string): Promise<void> {
  const metadata = await lstat(directory);
  if (
    !metadata.isDirectory() ||
    metadata.isSymbolicLink() ||
    Number(metadata.uid) !== currentUid() ||
    (Number(metadata.mode) & 0o077) !== 0
  ) {
    throw new Error("Owner export storage must be an owner-only real directory (0700).");
  }
}

async function assertExactPrivateFile(
  path: string,
  expectedBytes: number,
  expectedSha256: string,
): Promise<void> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const metadata = await handle.stat();
    if (
      !metadata.isFile() ||
      metadata.isSymbolicLink() ||
      metadata.nlink !== 1 ||
      Number(metadata.uid) !== currentUid() ||
      (Number(metadata.mode) & 0o777) !== 0o600 ||
      Number(metadata.size) !== expectedBytes
    ) {
      throw new Error("The local owner export file is not an exact owner-only regular file.");
    }
    const bytes = await handle.readFile();
    if (bytes.byteLength !== expectedBytes || sha256Hex(bytes) !== expectedSha256) {
      throw new Error("The existing local owner export file conflicts with cloud retrieval.");
    }
  } finally {
    await handle.close();
  }
}

function assertExistingExport(
  existing: typeof cloudOwnerMemberExports.$inferSelect,
  retrieval: OwnerMemberExportRetrieval,
  localRelativePath: string,
): void {
  if (
    existing.commandId !== retrieval.commandId ||
    existing.exportId !== retrieval.exportId ||
    existing.internalMemberId !== retrieval.internalMemberId ||
    existing.documentSha256 !== retrieval.documentSha256 ||
    existing.documentBytes !== retrieval.documentBytes ||
    existing.recordCount !== retrieval.recordCount ||
    existing.exportRowVersion !== retrieval.rowVersion ||
    existing.localRelativePath !== localRelativePath ||
    existing.finalizedAt.getTime() !== Date.parse(retrieval.finalizedAt) ||
    existing.retentionExpiresAt.getTime() !== Date.parse(retrieval.retentionExpiresAt)
  ) {
    throw new Error("The stored local owner export conflicts with cloud retrieval.");
  }
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (isCode(error, "ENOENT")) return false;
    throw error;
  }
}

function currentUid(): number {
  if (!process.getuid) throw new Error("Owner export storage requires POSIX ownership.");
  return process.getuid();
}

function isCode(error: unknown, code: string): boolean {
  return error instanceof Error && "code" in error && error.code === code;
}
