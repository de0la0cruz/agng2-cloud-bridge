import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it, vi } from "vitest";

import { CloudPrivateStorage } from "@agng/shared";

import {
  createProductionIngressBoundary,
  downloadExactIngressBody,
} from "../src/ingress-download.js";

const now = new Date("2026-07-16T20:00:00.000Z");
const bytes = new TextEncoder().encode("bounded private source");
const sha256 = createHash("sha256").update(bytes).digest("hex");
const capability = {
  capabilityVersion: "agng-ingress-download-capability-v1" as const,
  authorizationId: "123e4567-e89b-42d3-a456-426614174001",
  method: "GET" as const,
  url: "https://storage.example/private/object?token=do-not-log",
  expiresAt: "2026-07-16T20:01:00.000Z",
  jobId: "123e4567-e89b-42d3-a456-426614174002",
  uploadId: "123e4567-e89b-42d3-a456-426614174003",
  objectId: "123e4567-e89b-42d3-a456-426614174003",
  expectedBytes: bytes.byteLength,
  expectedSha256: sha256,
  expectedMediaType: "text/plain",
};

describe("bounded ingress download", () => {
  it("accepts only the exact bytes, MIME type, and checksum", async () => {
    const fetchImplementation = vi.fn<typeof fetch>(
      async () =>
        new Response(bytes, {
          status: 200,
          headers: {
            "content-length": String(bytes.byteLength),
            "content-type": "text/plain; charset=utf-8",
          },
        }),
    );
    await expect(
      downloadExactIngressBody({ capability, fetchImplementation, now }),
    ).resolves.toEqual(bytes);
    expect(fetchImplementation).toHaveBeenCalledWith(
      capability.url,
      expect.objectContaining({ method: "GET", redirect: "error", cache: "no-store" }),
    );
  });

  it.each([
    {
      name: "wrong MIME",
      response: () =>
        new Response(bytes, {
          headers: {
            "content-length": String(bytes.byteLength),
            "content-type": "application/pdf",
          },
        }),
      code: "ingress_download_media_type_mismatch",
    },
    {
      name: "wrong byte count",
      response: () =>
        new Response(new Uint8Array([...bytes, 1]), {
          headers: { "content-type": "text/plain" },
        }),
      code: "ingress_download_byte_count_mismatch",
    },
    {
      name: "wrong checksum",
      response: () =>
        new Response(
          bytes.map((value, index) => (index === 0 ? value ^ 1 : value)),
          {
            headers: {
              "content-length": String(bytes.byteLength),
              "content-type": "text/plain",
            },
          },
        ),
      code: "ingress_download_checksum_mismatch",
    },
  ])("rejects $name without returning a body", async ({ response, code }) => {
    await expect(
      downloadExactIngressBody({
        capability,
        fetchImplementation: vi.fn<typeof fetch>(async () => response()),
        now,
      }),
    ).rejects.toMatchObject({ safeCode: code });
  });

  it("rebinds a verified deterministic file after the file-write/DB-commit crash window", async () => {
    const root = await mkdtemp(join(tmpdir(), "agng-ingress-recovery-"));
    const storage = new CloudPrivateStorage(root);
    const ownerTenantId = "123e4567-e89b-42d3-a456-426614174010";
    const memberTenantId = "123e4567-e89b-42d3-a456-426614174011";
    const mappingId = "123e4567-e89b-42d3-a456-426614174012";
    const operationId = capability.authorizationId;
    const jobId = capability.jobId;
    await storage.writeIngress({
      memberTenantId,
      uploadId: capability.uploadId,
      expectedSha256: sha256,
      bytes,
    });
    const operation = {
      operationId,
      tenantId: ownerTenantId,
      cloudJobMappingId: mappingId,
      memberTenantId,
      cloudUploadId: capability.uploadId,
      idempotencyKey: `ingress:${jobId}:${capability.uploadId}`,
      leaseTokenSha256: createHash("sha256").update("lease-token").digest("hex"),
      expectedRowVersion: 4,
      status: "requested",
      authorizationGeneration: 1,
      downloadAuthorizationId: null as string | null,
      capabilitySha256: null as string | null,
      capabilityExpiresAt: null as Date | null,
      completedAt: null as Date | null,
      createdAt: now,
      updatedAt: now,
    };
    const imported: Record<string, unknown>[] = [];
    const fakeDb = fakeIngressDatabase(operation, imported);
    const client = {
      request: vi.fn(async () => capability),
    };
    const fetchImplementation = vi.fn<typeof fetch>();
    const boundary = createProductionIngressBoundary({
      db: fakeDb as never,
      ownerTenantId,
      deviceId: "123e4567-e89b-42d3-a456-426614174014",
      config: { downloadOrigin: new URL("https://storage.example") } as never,
      client: client as never,
      storage,
      fetchImplementation,
      now: () => now,
    });

    await boundary.prepare({
      mappingId,
      memberTenantId,
      localRunId: "123e4567-e89b-42d3-a456-426614174015",
      idempotencyKey: `claim:${jobId}`,
      claim: {
        jobId,
        lease: { leaseToken: "lease-token", rowVersion: 4 },
        uploads: [
          {
            uploadId: capability.uploadId,
            objectId: capability.objectId,
            opaqueObjectKey: "private/opaque-object",
            expectedBytes: bytes.byteLength,
            expectedSha256: sha256,
            detectedMediaType: "text/plain",
          },
        ],
      },
    } as never);

    expect(client.request).toHaveBeenCalledTimes(1);
    expect(fetchImplementation).not.toHaveBeenCalled();
    expect(imported).toHaveLength(1);
    expect(operation).toMatchObject({
      status: "completed",
      authorizationGeneration: 1,
      downloadAuthorizationId: capability.authorizationId,
      completedAt: now,
    });
  });

  it("advances an expired capability to one fresh generation before downloading", async () => {
    const root = await mkdtemp(join(tmpdir(), "agng-ingress-generation-"));
    const ownerTenantId = "123e4567-e89b-42d3-a456-426614174010";
    const memberTenantId = "123e4567-e89b-42d3-a456-426614174011";
    const mappingId = "123e4567-e89b-42d3-a456-426614174012";
    const priorOperationId = "123e4567-e89b-42d3-a456-426614174013";
    const operation = {
      operationId: priorOperationId,
      tenantId: ownerTenantId,
      cloudJobMappingId: mappingId,
      memberTenantId,
      cloudUploadId: capability.uploadId,
      idempotencyKey: `ingress:${capability.jobId}:${capability.uploadId}`,
      leaseTokenSha256: createHash("sha256").update("lease-token").digest("hex"),
      expectedRowVersion: 4,
      status: "authorized",
      authorizationGeneration: 1,
      downloadAuthorizationId: priorOperationId,
      capabilitySha256: "9".repeat(64),
      capabilityExpiresAt: new Date("2026-07-16T19:59:59.000Z"),
      completedAt: null as Date | null,
      createdAt: new Date("2026-07-16T19:58:00.000Z"),
      updatedAt: new Date("2026-07-16T19:59:00.000Z"),
    };
    const imported: Record<string, unknown>[] = [];
    const client = {
      request: vi.fn(async (request: Record<string, unknown>) => ({
        ...capability,
        authorizationId: request.operationId,
      })),
    };
    const fetchImplementation = vi.fn<typeof fetch>(
      async () =>
        new Response(bytes, {
          status: 200,
          headers: {
            "content-length": String(bytes.byteLength),
            "content-type": "text/plain",
          },
        }),
    );
    const boundary = createProductionIngressBoundary({
      db: fakeIngressDatabase(operation, imported) as never,
      ownerTenantId,
      deviceId: "123e4567-e89b-42d3-a456-426614174014",
      config: { downloadOrigin: new URL("https://storage.example") } as never,
      client: client as never,
      storage: new CloudPrivateStorage(root),
      fetchImplementation,
      now: () => now,
    });

    await boundary.prepare({
      mappingId,
      memberTenantId,
      localRunId: "123e4567-e89b-42d3-a456-426614174015",
      idempotencyKey: `claim:${capability.jobId}`,
      claim: {
        jobId: capability.jobId,
        lease: { leaseToken: "lease-token", rowVersion: 4 },
        uploads: [
          {
            uploadId: capability.uploadId,
            objectId: capability.objectId,
            opaqueObjectKey: "private/opaque-object",
            expectedBytes: bytes.byteLength,
            expectedSha256: sha256,
            detectedMediaType: "text/plain",
          },
        ],
      },
    } as never);

    expect(client.request).toHaveBeenCalledTimes(1);
    expect(fetchImplementation).toHaveBeenCalledTimes(1);
    expect(imported).toHaveLength(1);
    expect(operation).toMatchObject({
      status: "completed",
      authorizationGeneration: 2,
      idempotencyKey: `ingress:${capability.jobId}:${capability.uploadId}:g2`,
      completedAt: now,
    });
    expect(operation.operationId).not.toBe(priorOperationId);
    expect(operation.downloadAuthorizationId).toBe(operation.operationId);
  });
});

function fakeIngressDatabase(
  operation: Record<string, unknown>,
  imported: Record<string, unknown>[],
) {
  const query = {
    cloudImportedUploads: { findFirst: vi.fn(async () => imported[0]) },
    cloudIngressDownloadOperations: { findFirst: vi.fn(async () => operation) },
  };
  const transaction = {
    query,
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () => ({ for: async () => [operation] }),
        }),
      }),
    }),
    update: (table: unknown) => ({
      set: (patch: Record<string, unknown>) => ({
        where: () => {
          Object.assign(operation, patch);
          const result = Promise.resolve(table) as Promise<unknown> & {
            returning: () => Promise<Record<string, unknown>[]>;
          };
          result.returning = async () => [operation];
          return result;
        },
      }),
    }),
    insert: () => ({
      values: (value: Record<string, unknown>) => ({
        onConflictDoNothing: () => ({
          returning: async () => {
            imported.push(value);
            return [value];
          },
        }),
      }),
    }),
  };
  return {
    query,
    transaction: async <T>(callback: (tx: typeof transaction) => Promise<T>) =>
      callback(transaction),
  };
}
