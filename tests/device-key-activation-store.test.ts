import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  withDeviceKeyCeremonyAuthorizationChecksum,
  type DeviceKeyCeremonyConfirmation,
} from "@agng/cloud-contracts";
import { cloudPairingCeremonies } from "@agng/db";

import {
  commitCloudActivatedDeviceKeyMetadata,
  markCloudActivatedDeviceKeyStaged,
  markDeviceKeyCeremonyChallengeRequestExposed,
  persistCloudActivatedDeviceKeyReceipt,
  persistDeviceKeyCeremonyChallenge,
  persistDeviceKeyCeremonyPreflight,
  persistDeviceKeyCeremonyProofDigest,
} from "../src/device-key-activation-store.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const deviceId = "123e4567-e89b-42d3-a456-426614174001";
const enrollmentId = "123e4567-e89b-42d3-a456-426614174002";
const operationId = "123e4567-e89b-42d3-a456-426614174003";
const ownerCommandId = "123e4567-e89b-42d3-a456-426614174004";
const authorizationId = "123e4567-e89b-42d3-a456-426614174007";
const priorFingerprint = "a".repeat(64);
const activeFingerprint = "b".repeat(64);
const ownerConfirmationSha256 = "c".repeat(64);
const activatedAt = "2026-07-16T21:00:00.000Z";
const authorizationReceipt = withDeviceKeyCeremonyAuthorizationChecksum({
  receiptVersion: "agng-device-key-ceremony-authorization-v1",
  authorizationId,
  ceremonyId: enrollmentId,
  commandId: ownerCommandId,
  commandSha256: "d".repeat(64),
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
  authorizationReceiptSha256: authorizationReceipt.receiptSha256,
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

describe("durable cloud-active device-key receipt", () => {
  it("records a discoverable staged-key preflight before cloud proof and reconciles a lost response", async () => {
    const newPublicKey = Buffer.alloc(32, 7).toString("base64url");
    const newPublicKeySha256 = createHash("sha256")
      .update(Buffer.from(newPublicKey, "base64url"))
      .digest("hex");
    const oneTimeCode = Buffer.alloc(32, 8).toString("base64url");
    const oneTimeCodeSha256 = createHash("sha256").update(oneTimeCode).digest("hex");
    const state: { ceremony?: Record<string, unknown> } = {};
    const db = fakePreflightDatabase(state);
    const enrollment = {
      ceremonyVersion: "agng-device-key-ceremony-v1" as const,
      protocolVersion: "1.0.0" as const,
      ceremonyId: enrollmentId,
      operationId,
      authorizationId,
      authorizationReceiptSha256: authorizationReceipt.receiptSha256,
      ceremonyKind: "rotate" as const,
      deviceId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      oneTimeCode,
      expiresAt: "2026-07-16T21:05:00.000Z",
      localDisplayIdentity: "owner@example.test",
      newPublicKeyAlgorithm: "Ed25519" as const,
      newPublicKey,
      newPublicKeySha256,
      priorPublicKeySha256: priorFingerprint,
      buildIdentity: "agng-test-build-0001",
      ownerCommandSha256: "d".repeat(64),
      ownerConfirmationSha256,
      reasonCode: "owner_confirmed_rotation",
      priorKeyAuthorizationSignature: Buffer.alloc(64, 9).toString("base64url"),
    };

    await persistDeviceKeyCeremonyPreflight({
      db: db as never,
      ownerTenantId: tenantId,
      actorUserId: "owner-user",
      ownerCommandId,
      authorizationReceipt,
      enrollment,
      oneTimeCodeSha256,
    });
    expect(state.ceremony).toMatchObject({
      enrollmentId,
      operationId,
      status: "pending",
      publicKeyFingerprint: newPublicKeySha256,
      enrollmentCodeSha256: oneTimeCodeSha256,
    });
    expect(JSON.stringify(state.ceremony)).not.toContain(oneTimeCode);

    const challengeBytes = Buffer.alloc(32, 6);
    const challenge = {
      challengeVersion: "agng-device-key-ceremony-challenge-v1" as const,
      protocolVersion: "1.0.0" as const,
      ceremonyId: enrollmentId,
      operationId,
      challengeId: "123e4567-e89b-42d3-a456-426614174006",
      authorizationId,
      authorizationReceiptSha256: authorizationReceipt.receiptSha256,
      ceremonyKind: "rotate" as const,
      deviceId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      newPublicKeySha256,
      ownerConfirmationSha256,
      challenge: challengeBytes.toString("base64url"),
      challengeSha256: createHash("sha256").update(challengeBytes).digest("hex"),
      issuedAt: "2026-07-16T21:00:15.000Z",
      expiresAt: "2026-07-16T21:04:00.000Z",
    };
    await markDeviceKeyCeremonyChallengeRequestExposed({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
    });
    expect(
      await persistDeviceKeyCeremonyChallenge({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        challenge,
      }),
    ).toEqual({ idempotent: false });
    expect(
      await persistDeviceKeyCeremonyChallenge({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        challenge,
      }),
    ).toEqual({ idempotent: true });
    expect(state.ceremony).toMatchObject({
      status: "challenge_verified",
      challengeId: challenge.challengeId,
      challengeSha256: challenge.challengeSha256,
      attemptCount: 1,
    });

    const proof = {
      ceremonyVersion: "agng-device-key-ceremony-v1" as const,
      protocolVersion: "1.0.0" as const,
      ceremonyId: enrollmentId,
      operationId,
      challengeId: challenge.challengeId,
      authorizationId,
      authorizationReceiptSha256: authorizationReceipt.receiptSha256,
      ceremonyKind: "rotate" as const,
      deviceId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      newPublicKey,
      newPublicKeySha256,
      ownerConfirmationSha256,
      proofTimestamp: "2026-07-16T21:00:30.000Z",
      oneTimeCode,
      signature: Buffer.alloc(64, 9).toString("base64url"),
    };
    const persistedProof = await persistDeviceKeyCeremonyProofDigest({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      proof,
    });
    expect(persistedProof).toEqual({
      proofSha256: createHash("sha256")
        .update(Buffer.from(proof.signature, "base64url"))
        .digest("hex"),
      idempotent: false,
    });
    expect(state.ceremony).toMatchObject({ proofSha256: persistedProof.proofSha256 });
    expect(JSON.stringify(state.ceremony)).not.toContain(proof.oneTimeCode);
    expect(JSON.stringify(state.ceremony)).not.toContain(proof.signature);
    await expect(
      persistDeviceKeyCeremonyProofDigest({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        proof,
      }),
    ).resolves.toEqual({ proofSha256: persistedProof.proofSha256, idempotent: true });

    // Simulate cloud activation followed by loss of the HTTP response. The restart retrieves the
    // exact idempotent confirmation and binds it to the already-discoverable preflight row.
    const recoveredConfirmation = {
      ...confirmation,
      activePublicKeySha256: newPublicKeySha256,
    };
    await persistCloudActivatedDeviceKeyReceipt({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: recoveredConfirmation,
    });
    expect(state.ceremony).toMatchObject({
      status: "cloud_activated",
      publicKeyFingerprint: newPublicKeySha256,
      confirmationReceipt: recoveredConfirmation,
    });
  });

  it("persists confirmation before staging and advances metadata idempotently", async () => {
    const ceremony = {
      id: enrollmentId,
      tenantId,
      enrollmentId,
      ceremonyKind: "rotate",
      operationId,
      authorizationId,
      authorizationReceipt,
      authorizationReceiptSha256: authorizationReceipt.receiptSha256,
      expectedDeviceRowVersion: 7,
      authorizationRowVersion: 0,
      actorUserId: "owner-user",
      ownerCommandId,
      ownerCommandSha256: "d".repeat(64),
      ownerConfirmationSha256,
      enrollmentCodeSha256: "e".repeat(64),
      publicKeyFingerprint: activeFingerprint,
      priorPublicKeyFingerprint: priorFingerprint,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "challenge_verified",
      attemptCount: 1,
      maximumAttempts: 5,
      expiresAt: new Date("2026-07-16T21:05:00.000Z"),
      proofSha256: "f".repeat(64),
      confirmationReceipt: null,
      confirmationReceiptSha256: null,
      confirmedDeviceRowVersion: null,
      cloudActivatedAt: null,
      localStagedAt: null,
      consumedAt: null,
      localCleanupCompletedAt: null,
      terminalResolutionReceipt: null,
      terminalResolutionReceiptSha256: null,
      deviceId,
      createdAt: new Date("2026-07-16T20:59:00.000Z"),
      updatedAt: new Date("2026-07-16T20:59:00.000Z"),
    };
    const device = {
      id: "123e4567-e89b-42d3-a456-426614174005",
      tenantId,
      deviceId,
      keyVersion: 1,
      publicKeyFingerprint: priorFingerprint,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "paused",
      pairedAt: new Date("2026-07-15T20:00:00.000Z"),
      rotatedAt: null,
      revokedAt: null,
      unpairedAt: null,
      lastHeartbeatAt: null,
      lastClaimAt: null,
      lastDeliveryAt: null,
      rowVersion: 7,
      createdAt: new Date("2026-07-15T20:00:00.000Z"),
      updatedAt: new Date("2026-07-15T20:00:00.000Z"),
    };
    const db = fakeDatabase(ceremony, device);

    Object.assign(ceremony, { proofSha256: null });
    await expect(
      persistCloudActivatedDeviceKeyReceipt({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        confirmation,
      }),
    ).rejects.toThrow(/cannot accept a cloud receipt/u);
    Object.assign(ceremony, { proofSha256: "f".repeat(64) });

    const receipt = await persistCloudActivatedDeviceKeyReceipt({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation,
    });
    expect(receipt.idempotent).toBe(false);
    expect(ceremony.status).toBe("cloud_activated");
    expect(ceremony.confirmationReceiptSha256).toBe(receipt.receiptSha256);

    const replay = await persistCloudActivatedDeviceKeyReceipt({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation,
    });
    expect(replay).toEqual({ receiptSha256: receipt.receiptSha256, idempotent: true });

    await markCloudActivatedDeviceKeyStaged({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation,
    });
    expect(ceremony.status).toBe("local_staged");

    await commitCloudActivatedDeviceKeyMetadata({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation,
    });
    expect(device).toMatchObject({
      keyVersion: 2,
      publicKeyFingerprint: activeFingerprint,
      status: "offline",
      rowVersion: 9,
    });
    expect(ceremony.status).toBe("consumed");

    await commitCloudActivatedDeviceKeyMetadata({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation,
    });
    expect(device.rowVersion).toBe(9);
  });

  it("rejects a cloud receipt that does not advance the exact authorized device row", async () => {
    const ceremony = {
      id: enrollmentId,
      tenantId,
      enrollmentId,
      ceremonyKind: "rotate",
      operationId,
      authorizationId,
      authorizationReceipt,
      authorizationReceiptSha256: authorizationReceipt.receiptSha256,
      expectedDeviceRowVersion: 7,
      authorizationRowVersion: 0,
      actorUserId: "owner-user",
      ownerCommandId,
      ownerCommandSha256: "d".repeat(64),
      ownerConfirmationSha256,
      enrollmentCodeSha256: "e".repeat(64),
      publicKeyFingerprint: activeFingerprint,
      priorPublicKeyFingerprint: priorFingerprint,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "challenge_verified",
      attemptCount: 1,
      maximumAttempts: 5,
      expiresAt: new Date("2026-07-16T21:05:00.000Z"),
      proofSha256: "f".repeat(64),
      confirmationReceipt: null,
      confirmationReceiptSha256: null,
      confirmedDeviceRowVersion: null,
      cloudActivatedAt: null,
      localStagedAt: null,
      consumedAt: null,
      deviceId,
      createdAt: new Date("2026-07-16T20:59:00.000Z"),
      updatedAt: new Date("2026-07-16T20:59:00.000Z"),
    };
    const db = fakeDatabase(ceremony, {});

    await expect(
      persistCloudActivatedDeviceKeyReceipt({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        confirmation: { ...confirmation, deviceRowVersion: 10 },
      }),
    ).rejects.toThrow(/does not match/u);
    expect(ceremony.confirmationReceipt).toBeNull();
  });

  it("commits exact re-pair metadata across the cloud revocation row increment", async () => {
    const fixture = rePairFixture(7);
    const db = fakeDatabase(fixture.ceremony, fixture.device);
    await persistCloudActivatedDeviceKeyReceipt({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: fixture.confirmation,
    });
    await markCloudActivatedDeviceKeyStaged({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: fixture.confirmation,
    });
    await commitCloudActivatedDeviceKeyMetadata({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: fixture.confirmation,
    });
    expect(fixture.device).toMatchObject({
      keyVersion: 2,
      publicKeyFingerprint: activeFingerprint,
      rowVersion: 9,
    });
    expect(fixture.ceremony.status).toBe("consumed");
  });

  it.each([6, 8])("rejects stale or future local re-pair row %i", async (localRowVersion) => {
    const fixture = rePairFixture(localRowVersion);
    const db = fakeDatabase(fixture.ceremony, fixture.device);
    await persistCloudActivatedDeviceKeyReceipt({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: fixture.confirmation,
    });
    await markCloudActivatedDeviceKeyStaged({
      db: db as never,
      ownerTenantId: tenantId,
      enrollmentId,
      confirmation: fixture.confirmation,
    });
    await expect(
      commitCloudActivatedDeviceKeyMetadata({
        db: db as never,
        ownerTenantId: tenantId,
        enrollmentId,
        confirmation: fixture.confirmation,
      }),
    ).rejects.toThrow(/changed outside this ceremony/u);
    expect(fixture.device.rowVersion).toBe(localRowVersion);
  });
});

function rePairFixture(localRowVersion: number) {
  const authorization = withDeviceKeyCeremonyAuthorizationChecksum({
    receiptVersion: "agng-device-key-ceremony-authorization-v1",
    authorizationId,
    ceremonyId: enrollmentId,
    commandId: ownerCommandId,
    commandSha256: "d".repeat(64),
    ownerConfirmationSha256,
    ceremonyKind: "re_pair",
    deviceId,
    expectedDeviceRowVersion: 8,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    priorPublicKeySha256: priorFingerprint,
    reasonCode: "owner_recovery",
    issuedAt: "2026-07-16T20:59:00.000Z",
    expiresAt: "2026-07-16T21:05:00.000Z",
    authorizationRowVersion: 1,
  });
  const rePairConfirmation: DeviceKeyCeremonyConfirmation = {
    ...confirmation,
    authorizationReceiptSha256: authorization.receiptSha256,
    ceremonyKind: "re_pair",
    expectedDeviceRowVersion: 8,
    deviceRowVersion: 9,
  };
  return {
    authorization,
    confirmation: rePairConfirmation,
    ceremony: {
      id: enrollmentId,
      tenantId,
      enrollmentId,
      ceremonyKind: "re_pair",
      operationId,
      authorizationId,
      authorizationReceipt: authorization,
      authorizationReceiptSha256: authorization.receiptSha256,
      expectedDeviceRowVersion: 8,
      authorizationRowVersion: 1,
      actorUserId: "owner-user",
      ownerCommandId,
      ownerCommandSha256: "d".repeat(64),
      ownerConfirmationSha256,
      enrollmentCodeSha256: "e".repeat(64),
      publicKeyFingerprint: activeFingerprint,
      priorPublicKeyFingerprint: priorFingerprint,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "challenge_verified",
      attemptCount: 1,
      maximumAttempts: 5,
      expiresAt: new Date("2026-07-16T21:05:00.000Z"),
      proofSha256: "f".repeat(64),
      confirmationReceipt: null,
      confirmationReceiptSha256: null,
      confirmedDeviceRowVersion: null,
      cloudActivatedAt: null,
      localStagedAt: null,
      consumedAt: null,
      deviceId,
      createdAt: new Date("2026-07-16T20:59:00.000Z"),
      updatedAt: new Date("2026-07-16T20:59:00.000Z"),
    },
    device: {
      id: "123e4567-e89b-42d3-a456-426614174005",
      tenantId,
      deviceId,
      keyVersion: 1,
      publicKeyFingerprint: priorFingerprint,
      protocolVersion: "1.0.0",
      buildIdentity: "agng-test-build-0001",
      status: "revoked",
      pairedAt: new Date("2026-07-15T20:00:00.000Z"),
      rotatedAt: null,
      revokedAt: null,
      unpairedAt: null,
      lastHeartbeatAt: null,
      lastClaimAt: null,
      lastDeliveryAt: null,
      rowVersion: localRowVersion,
      createdAt: new Date("2026-07-15T20:00:00.000Z"),
      updatedAt: new Date("2026-07-15T20:00:00.000Z"),
    },
  };
}

function fakeDatabase(ceremony: Record<string, unknown>, device: Record<string, unknown>) {
  const transaction = {
    query: {
      cloudBridgeDevices: { findFirst: async () => device },
    },
    select: () => ({
      from: (table: unknown) => ({
        where: () => ({
          limit: () => ({
            for: async () => [table === cloudPairingCeremonies ? ceremony : device],
          }),
        }),
      }),
    }),
    update: (table: unknown) => ({
      set: (patch: Record<string, unknown>) => ({
        where: async () => {
          Object.assign(table === cloudPairingCeremonies ? ceremony : device, patch);
        },
      }),
    }),
  };
  return {
    transaction: async <T>(callback: (value: typeof transaction) => Promise<T>) =>
      callback(transaction),
  };
}

function fakePreflightDatabase(state: { ceremony?: Record<string, unknown> }) {
  const transaction = {
    query: {
      cloudPairingCeremonies: { findFirst: async () => state.ceremony },
    },
    insert: () => ({
      values: (value: Record<string, unknown>) => ({
        onConflictDoNothing: () => ({
          returning: async () => {
            if (state.ceremony) return [];
            state.ceremony = {
              id: enrollmentId,
              attemptCount: 0,
              maximumAttempts: 5,
              challengeId: null,
              challengeSha256: null,
              challengeExpiresAt: null,
              proofSha256: null,
              confirmationReceipt: null,
              confirmationReceiptSha256: null,
              cloudActivatedAt: null,
              localStagedAt: null,
              consumedAt: null,
              localCleanupCompletedAt: null,
              terminalResolutionReceipt: null,
              terminalResolutionReceiptSha256: null,
              ...value,
            };
            return [state.ceremony];
          },
        }),
      }),
    }),
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () => ({ for: async () => (state.ceremony ? [state.ceremony] : []) }),
        }),
      }),
    }),
    update: () => ({
      set: (patch: Record<string, unknown>) => ({
        where: async () => Object.assign(state.ceremony ?? {}, patch),
      }),
    }),
  };
  return {
    transaction: async <T>(callback: (value: typeof transaction) => Promise<T>) =>
      callback(transaction),
  };
}
