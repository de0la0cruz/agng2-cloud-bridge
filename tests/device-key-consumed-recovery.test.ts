import { describe, expect, it, vi } from "vitest";

import {
  canonicalizeJson,
  sha256Hex,
  withDeviceKeyCeremonyAuthorizationChecksum,
  type DeviceKeyCeremonyConfirmation,
} from "@agng/cloud-contracts";
import { cloudPairingCeremonies } from "@agng/db";

const keychainBoundary = vi.hoisted(() => ({
  cleanup: vi.fn(async () => undefined),
  recover: vi.fn(async () => undefined),
}));

vi.mock("../src/device-key-ceremony.js", () => ({
  commitLocalDeviceKeyActivation: keychainBoundary.cleanup,
  recoverCloudActivatedDeviceKey: keychainBoundary.recover,
}));

import { recoverLatestCloudActivatedDeviceKey } from "../src/device-key-activation-store.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const deviceId = "123e4567-e89b-42d3-a456-426614174001";
const enrollmentId = "123e4567-e89b-42d3-a456-426614174002";
const operationId = "123e4567-e89b-42d3-a456-426614174003";
const ownerCommandId = "123e4567-e89b-42d3-a456-426614174004";
const authorizationId = "123e4567-e89b-42d3-a456-426614174005";
const priorFingerprint = "a".repeat(64);
const activeFingerprint = "b".repeat(64);
const ownerConfirmationSha256 = "c".repeat(64);
const activatedAt = "2026-07-16T21:00:00.000Z";

describe("consumed device-key cleanup recovery", () => {
  it("cleans recovery items only after exact consumed metadata verification", async () => {
    keychainBoundary.cleanup.mockClear();
    keychainBoundary.recover.mockClear();
    const fixture = consumedFixture();

    await expect(
      recoverLatestCloudActivatedDeviceKey({
        db: fakeRecoveryDatabase(fixture.ceremony, fixture.device) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG consumed recovery test",
      }),
    ).resolves.toBe("cleanup_reconciled");

    expect(keychainBoundary.recover).not.toHaveBeenCalled();
    expect(keychainBoundary.cleanup).toHaveBeenCalledOnce();
    expect(fixture.ceremony.localCleanupCompletedAt).toBeInstanceOf(Date);
  });

  it("permits legitimate post-consumption status and row-version evolution for the same key", async () => {
    keychainBoundary.cleanup.mockClear();
    const fixture = consumedFixture();
    fixture.device.status = "online";
    fixture.device.rowVersion = 12;
    fixture.device.rotatedAt = new Date("2026-07-16T21:00:01.000Z");

    await expect(
      recoverLatestCloudActivatedDeviceKey({
        db: fakeRecoveryDatabase(fixture.ceremony, fixture.device) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG consumed recovery test",
      }),
    ).resolves.toBe("cleanup_reconciled");
    expect(keychainBoundary.cleanup).toHaveBeenCalledOnce();
  });

  it.each([
    [
      "key version",
      (fixture: ReturnType<typeof consumedFixture>) => (fixture.device.keyVersion = 1),
    ],
    [
      "public-key fingerprint",
      (fixture: ReturnType<typeof consumedFixture>) =>
        (fixture.device.publicKeyFingerprint = "d".repeat(64)),
    ],
    [
      "regressed row version",
      (fixture: ReturnType<typeof consumedFixture>) => (fixture.device.rowVersion = 8),
    ],
    [
      "durable receipt body",
      (fixture: ReturnType<typeof consumedFixture>) => {
        fixture.ceremony.confirmationReceipt = {
          ...fixture.confirmation,
          activatedAt: "2026-07-16T21:00:01.000Z",
        };
      },
    ],
    [
      "durable activation timestamp",
      (fixture: ReturnType<typeof consumedFixture>) =>
        (fixture.ceremony.cloudActivatedAt = new Date("2026-07-16T21:00:01.000Z")),
    ],
  ])("retains recovery items when %s is tampered", async (_label, tamper) => {
    keychainBoundary.cleanup.mockClear();
    keychainBoundary.recover.mockClear();
    const fixture = consumedFixture();
    tamper(fixture);

    await expect(
      recoverLatestCloudActivatedDeviceKey({
        db: fakeRecoveryDatabase(fixture.ceremony, fixture.device) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG consumed recovery test",
      }),
    ).rejects.toThrow(/confirmation|metadata|receipt/u);

    expect(keychainBoundary.recover).not.toHaveBeenCalled();
    expect(keychainBoundary.cleanup).not.toHaveBeenCalled();
  });
});

function consumedFixture() {
  const authorization = withDeviceKeyCeremonyAuthorizationChecksum({
    receiptVersion: "agng-device-key-ceremony-authorization-v1",
    authorizationId,
    ceremonyId: enrollmentId,
    commandId: ownerCommandId,
    commandSha256: "e".repeat(64),
    ownerConfirmationSha256,
    ceremonyKind: "rotate",
    deviceId,
    expectedDeviceRowVersion: 7,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    priorPublicKeySha256: priorFingerprint,
    reasonCode: "owner_confirmed_rotation",
    issuedAt: "2026-07-16T20:59:00.000Z",
    expiresAt: "2026-07-16T21:05:00.000Z",
    authorizationRowVersion: 0,
  });
  const confirmation: DeviceKeyCeremonyConfirmation = {
    resultVersion: "agng-device-key-ceremony-confirmation-v1",
    ceremonyId: enrollmentId,
    operationId,
    authorizationId,
    authorizationReceiptSha256: authorization.receiptSha256,
    ceremonyKind: "rotate",
    deviceId,
    priorKeyVersion: 1,
    activeKeyVersion: 2,
    priorPublicKeySha256: priorFingerprint,
    activePublicKeySha256: activeFingerprint,
    ownerConfirmationSha256,
    expectedDeviceRowVersion: 7,
    deviceRowVersion: 9,
    outcome: "activated",
    activatedAt,
    requiresSessionRefresh: true,
  };
  const receiptSha256 = sha256Hex(canonicalizeJson(confirmation));
  return {
    confirmation,
    ceremony: {
      tenantId,
      enrollmentId,
      ceremonyKind: "rotate",
      operationId,
      authorizationId,
      authorizationReceipt: authorization,
      authorizationReceiptSha256: authorization.receiptSha256,
      expectedDeviceRowVersion: 7,
      authorizationRowVersion: 0,
      actorUserId: "owner-user",
      ownerCommandId,
      ownerCommandSha256: "e".repeat(64),
      ownerConfirmationSha256,
      enrollmentCodeSha256: "f".repeat(64),
      publicKeyFingerprint: activeFingerprint,
      priorPublicKeyFingerprint: priorFingerprint,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "consumed",
      expiresAt: new Date("2026-07-16T21:05:00.000Z"),
      confirmationReceipt: confirmation,
      confirmationReceiptSha256: receiptSha256,
      confirmedDeviceRowVersion: 9,
      cloudActivatedAt: new Date(activatedAt),
      localStagedAt: new Date(activatedAt),
      consumedAt: new Date(activatedAt),
      localCleanupCompletedAt: null as Date | null,
      terminalResolutionReceipt: null,
      terminalResolutionReceiptSha256: null,
      deviceId,
    },
    device: {
      tenantId,
      deviceId,
      keyVersion: 2,
      publicKeyFingerprint: activeFingerprint,
      rowVersion: 9,
      rotatedAt: new Date(activatedAt),
      status: "offline",
      revokedAt: null,
      unpairedAt: null,
    },
  };
}

function fakeRecoveryDatabase(ceremony: Record<string, unknown>, device: Record<string, unknown>) {
  const transaction = {
    select: () => ({
      from: (table: unknown) => ({
        where: () => ({
          limit: () => ({
            for: async () => [table === cloudPairingCeremonies ? ceremony : device],
          }),
        }),
      }),
    }),
    update: () => ({
      set: (values: Record<string, unknown>) => ({
        where: async () => {
          Object.assign(ceremony, values);
        },
      }),
    }),
  };
  return {
    query: {
      cloudPairingCeremonies: { findMany: async () => [ceremony] },
    },
    transaction: async <T>(callback: (value: typeof transaction) => Promise<T>) =>
      callback(transaction),
  };
}
