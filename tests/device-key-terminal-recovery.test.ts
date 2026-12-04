import {
  canonicalizeJson,
  DeviceKeyCeremonyLocalCancellationReceiptSchema,
  deviceKeyCeremonyRecoveryQuerySha256,
  sha256Hex,
  type DeviceKeyCeremonyConfirmationQuery,
  type DeviceKeyCeremonyRecoveryResult,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import {
  markTerminalDeviceKeyCleanupCompleted,
  markUnsubmittedDeviceKeyCleanupCompleted,
} from "../src/device-key-activation-store.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";

describe("authoritative terminal device-key recovery", () => {
  it("persists the exact cloud receipt and cleanup marker in one local transaction", async () => {
    const query = recoveryQuery();
    const result = terminalResult(query);
    const ceremony = localCeremony(query);
    const cleanup = vi.fn(async () => {
      expect(ceremony.status).toBe("challenge_verified");
      expect(ceremony.localCleanupCompletedAt).toBeNull();
    });

    await markTerminalDeviceKeyCleanupCompleted({
      db: fakeDatabase(ceremony) as never,
      ownerTenantId: tenantId,
      enrollmentId: query.ceremonyId,
      query,
      result,
      cleanupRecoveryItems: cleanup,
      at: new Date("2026-07-16T20:11:00.000Z"),
    });

    expect(ceremony.status).toBe("expired");
    expect(ceremony.localCleanupCompletedAt).toEqual(new Date("2026-07-16T20:11:00.000Z"));
    expect(ceremony.terminalResolutionReceipt).toEqual(result);
    expect(ceremony.terminalResolutionReceiptSha256).toBe(sha256Hex(canonicalizeJson(result)));
    expect(cleanup).toHaveBeenCalledOnce();
  });

  it("rejects a result for any different exact query without marking cleanup", async () => {
    const query = recoveryQuery();
    const ceremony = localCeremony(query);
    const result = { ...terminalResult(query), querySha256: "f".repeat(64) };

    await expect(
      markTerminalDeviceKeyCleanupCompleted({
        db: fakeDatabase(ceremony) as never,
        ownerTenantId: tenantId,
        enrollmentId: query.ceremonyId,
        query,
        result,
        cleanupRecoveryItems: vi.fn(),
      }),
    ).rejects.toThrow(/exact query/u);
    expect(ceremony.localCleanupCompletedAt).toBeNull();
    expect(ceremony.terminalResolutionReceipt).toBeNull();
  });

  it("rejects local proof-binding drift even under an otherwise valid terminal receipt", async () => {
    const query = recoveryQuery();
    const ceremony = { ...localCeremony(query), proofSha256: "e".repeat(64) };

    await expect(
      markTerminalDeviceKeyCleanupCompleted({
        db: fakeDatabase(ceremony) as never,
        ownerTenantId: tenantId,
        enrollmentId: query.ceremonyId,
        query,
        result: terminalResult(query),
        cleanupRecoveryItems: vi.fn(),
      }),
    ).rejects.toThrow(/local exact query/u);
    expect(ceremony.localCleanupCompletedAt).toBeNull();
  });

  it("records a discriminated local receipt only for an unexposed pre-proof attempt", async () => {
    const query = recoveryQuery();
    const ceremony = {
      ...localCeremony(query),
      status: "pending",
      attemptCount: 0,
      challengeId: null,
      challengeSha256: null,
      challengeExpiresAt: null,
      proofSha256: null,
    };

    await markUnsubmittedDeviceKeyCleanupCompleted({
      db: fakeDatabase(ceremony) as never,
      ownerTenantId: tenantId,
      enrollmentId: query.ceremonyId,
      cleanupRecoveryItems: vi.fn(async () => undefined),
      at: new Date("2026-07-16T20:09:00.000Z"),
    });

    expect(ceremony.status).toBe("cancelled");
    expect(ceremony.localCleanupCompletedAt).toEqual(new Date("2026-07-16T20:09:00.000Z"));
    expect(ceremony.terminalResolutionReceipt).toMatchObject({
      receiptVersion: "agng-device-key-local-cancellation-v1",
      ceremonyId: query.ceremonyId,
      proofState: "not_submitted",
      terminalStatus: "cancelled",
    });
    const receipt = DeviceKeyCeremonyLocalCancellationReceiptSchema.parse(
      ceremony.terminalResolutionReceipt,
    );
    expect(ceremony.terminalResolutionReceiptSha256).toBe(sha256Hex(canonicalizeJson(receipt)));
  });

  it.each([
    ["challenge transport", { attemptCount: 1 }],
    ["durable challenge", { challengeId: recoveryQuery().challengeId }],
    ["proof", { proofSha256: recoveryQuery().proofSha256 }],
  ])("rejects a local cancellation receipt after %s exposure", async (_label, exposure) => {
    const query = recoveryQuery();
    const ceremony = {
      ...localCeremony(query),
      status: "pending",
      attemptCount: 0,
      challengeId: null,
      challengeSha256: null,
      challengeExpiresAt: null,
      proofSha256: null,
      ...exposure,
    };

    await expect(
      markUnsubmittedDeviceKeyCleanupCompleted({
        db: fakeDatabase(ceremony) as never,
        ownerTenantId: tenantId,
        enrollmentId: query.ceremonyId,
        cleanupRecoveryItems: vi.fn(),
      }),
    ).rejects.toThrow(/authoritative cloud recovery/u);
    expect(ceremony.localCleanupCompletedAt).toBeNull();
    expect(ceremony.terminalResolutionReceipt).toBeNull();
  });
});

function recoveryQuery(): DeviceKeyCeremonyConfirmationQuery {
  return {
    queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
    protocolVersion: "1.0.0",
    ceremonyId: "123e4567-e89b-42d3-a456-426614174001",
    operationId: "123e4567-e89b-42d3-a456-426614174002",
    authorizationId: "123e4567-e89b-42d3-a456-426614174003",
    authorizationReceiptSha256: "1".repeat(64),
    commandId: "123e4567-e89b-42d3-a456-426614174004",
    commandSha256: "2".repeat(64),
    ceremonyKind: "rotate",
    deviceId: "123e4567-e89b-42d3-a456-426614174005",
    currentKeyVersion: 3,
    nextKeyVersion: 4,
    priorPublicKeySha256: "3".repeat(64),
    newPublicKeySha256: "4".repeat(64),
    ownerConfirmationSha256: "5".repeat(64),
    expectedDeviceRowVersion: 7,
    challengeId: "123e4567-e89b-42d3-a456-426614174006",
    challengeSha256: "6".repeat(64),
    proofSha256: "7".repeat(64),
  };
}

function terminalResult(
  query: DeviceKeyCeremonyConfirmationQuery,
): Extract<DeviceKeyCeremonyRecoveryResult, { status: "terminal_unconsumed" }> {
  return {
    resultVersion: "agng-device-key-ceremony-recovery-v1",
    status: "terminal_unconsumed",
    querySha256: deviceKeyCeremonyRecoveryQuerySha256(query),
    terminalStatus: "expired",
    terminalAt: "2026-07-16T20:10:00.000Z",
  };
}

function localCeremony(query: DeviceKeyCeremonyConfirmationQuery) {
  return {
    tenantId,
    enrollmentId: query.ceremonyId,
    operationId: query.operationId,
    authorizationId: query.authorizationId,
    authorizationReceiptSha256: query.authorizationReceiptSha256,
    ownerCommandId: query.commandId,
    ownerCommandSha256: query.commandSha256,
    ceremonyKind: query.ceremonyKind,
    deviceId: query.deviceId,
    currentKeyVersion: query.currentKeyVersion,
    nextKeyVersion: query.nextKeyVersion,
    priorPublicKeyFingerprint: query.priorPublicKeySha256,
    publicKeyFingerprint: query.newPublicKeySha256,
    ownerConfirmationSha256: query.ownerConfirmationSha256,
    expectedDeviceRowVersion: query.expectedDeviceRowVersion,
    challengeId: query.challengeId,
    challengeSha256: query.challengeSha256,
    proofSha256: query.proofSha256,
    protocolVersion: query.protocolVersion,
    status: "challenge_verified",
    attemptCount: 1,
    maximumAttempts: 5,
    challengeExpiresAt: new Date("2026-07-16T20:05:00.000Z"),
    confirmationReceipt: null,
    cloudActivatedAt: null,
    localStagedAt: null,
    consumedAt: null,
    localCleanupCompletedAt: null as Date | null,
    terminalResolutionReceipt: null as Record<string, unknown> | null,
    terminalResolutionReceiptSha256: null as string | null,
    updatedAt: new Date("2026-07-16T20:00:00.000Z"),
  };
}

function fakeDatabase<T extends Record<string, unknown>>(ceremony: T) {
  const transaction = {
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () => ({ for: async () => [ceremony] }),
        }),
      }),
    }),
    update: () => ({
      set: (values: Partial<T>) => ({
        where: async () => {
          Object.assign(ceremony, values);
        },
      }),
    }),
  };
  return {
    transaction: async <T>(callback: (value: typeof transaction) => Promise<T>) =>
      callback(transaction),
  };
}
