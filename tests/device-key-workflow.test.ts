import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import type {
  DeviceKeyCeremonyConfirmationQuery,
  DeviceKeyCeremonyPreProofResolutionQuery,
  DeviceKeyCeremonyRecoveryResult,
} from "@agng/cloud-contracts";
import {
  deviceKeyCeremonyPreProofResolutionQuerySha256,
  deviceKeyCeremonyRecoveryQuerySha256,
} from "@agng/cloud-contracts";
import { describe, expect, it, vi } from "vitest";

import {
  assertDeviceKeyReconciliationAllowsNewCeremony,
  reconcileDeviceKeyCeremony,
  type DeviceKeyCeremonyCloudBoundary,
} from "../src/device-key-workflow.js";
import { KeychainCommandError, type KeychainCommandRunner } from "../src/keychain.js";

const tenantId = "123e4567-e89b-42d3-a456-426614174000";

describe("device-key ceremony crash reconciliation", () => {
  it("returns pending_unconfirmed for an authoritative pending result and retains the exact proof-bound identity", async () => {
    const ceremony = durableChallengeVerifiedCeremony();
    const queryConfirmation = vi.fn(async (query: DeviceKeyCeremonyConfirmationQuery) =>
      pendingResult(query),
    );

    await expect(
      reconcileDeviceKeyCeremony({
        db: fakeDatabase([ceremony]) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge workflow test",
        cloud: cloudBoundary(queryConfirmation),
      }),
    ).resolves.toBe("pending_unconfirmed");

    expect(queryConfirmation).toHaveBeenCalledOnce();
    expect(queryConfirmation).toHaveBeenCalledWith({
      queryVersion: "agng-device-key-ceremony-confirmation-query-v1",
      protocolVersion: "1.0.0",
      ceremonyId: ceremony.enrollmentId,
      operationId: ceremony.operationId,
      authorizationId: ceremony.authorizationId,
      authorizationReceiptSha256: ceremony.authorizationReceiptSha256,
      commandId: ceremony.ownerCommandId,
      commandSha256: ceremony.ownerCommandSha256,
      ceremonyKind: "rotate",
      deviceId: ceremony.deviceId,
      currentKeyVersion: 3,
      nextKeyVersion: 4,
      priorPublicKeySha256: ceremony.priorPublicKeyFingerprint,
      newPublicKeySha256: ceremony.publicKeyFingerprint,
      ownerConfirmationSha256: ceremony.ownerConfirmationSha256,
      expectedDeviceRowVersion: 7,
      challengeId: ceremony.challengeId,
      challengeSha256: ceremony.challengeSha256,
      proofSha256: ceremony.proofSha256,
    });
    expect(JSON.stringify(ceremony)).not.toContain("oneTimeCode");
    expect(JSON.stringify(ceremony)).not.toContain("signature");
  });

  it("does not let a newer pre-proof row mask an older proof-bound ceremony", async () => {
    const proofBound = durableChallengeVerifiedCeremony();
    const newerPreProof = {
      ...durableChallengeVerifiedCeremony(),
      enrollmentId: "123e4567-e89b-42d3-a456-426614174007",
      operationId: "123e4567-e89b-42d3-a456-426614174008",
      challengeId: null,
      challengeSha256: null,
      proofSha256: null,
      status: "pending",
      updatedAt: new Date("2026-07-16T22:00:00.000Z"),
    };
    const queryConfirmation = vi.fn(async (query: DeviceKeyCeremonyConfirmationQuery) =>
      pendingResult(query),
    );

    await expect(
      reconcileDeviceKeyCeremony({
        db: fakeDatabase([newerPreProof, proofBound]) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge workflow test",
        cloud: cloudBoundary(queryConfirmation),
      }),
    ).rejects.toThrow(/Multiple unfinished device-key ceremonies/u);

    expect(queryConfirmation).not.toHaveBeenCalled();
  });

  it("fails closed when more than one proof-bound ceremony remains unresolved", async () => {
    const first = durableChallengeVerifiedCeremony();
    const second = {
      ...durableChallengeVerifiedCeremony(),
      enrollmentId: "123e4567-e89b-42d3-a456-426614174007",
      operationId: "123e4567-e89b-42d3-a456-426614174008",
      updatedAt: new Date("2026-07-16T22:00:00.000Z"),
    };
    const queryConfirmation = vi.fn(async (query: DeviceKeyCeremonyConfirmationQuery) =>
      pendingResult(query),
    );

    await expect(
      reconcileDeviceKeyCeremony({
        db: fakeDatabase([second, first]) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge workflow test",
        cloud: cloudBoundary(queryConfirmation),
      }),
    ).rejects.toThrow(/Multiple unfinished device-key ceremonies/u);
    expect(queryConfirmation).not.toHaveBeenCalled();
  });

  it("blocks a second ceremony while confirmation is unknown without claiming cleanup", () => {
    expect(() => assertDeviceKeyReconciliationAllowsNewCeremony("pending_unconfirmed")).toThrow(
      /temporary key was intentionally retained; no new ceremony may begin/u,
    );
    expect(() =>
      assertDeviceKeyReconciliationAllowsNewCeremony("cloud_confirmation_recovered"),
    ).not.toThrow();
  });

  it("does not query the cloud when no durable proof digest exists", async () => {
    const queryConfirmation = vi.fn(async (query: DeviceKeyCeremonyConfirmationQuery) =>
      pendingResult(query),
    );
    await expect(
      reconcileDeviceKeyCeremony({
        db: fakeDatabase([]) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge workflow test",
        cloud: cloudBoundary(queryConfirmation),
      }),
    ).resolves.toBe("none");
    expect(queryConfirmation).not.toHaveBeenCalled();
  });

  it("authoritatively cancels a challenge commit whose response was lost before local persistence", async () => {
    const ceremony = {
      ...durableChallengeVerifiedCeremony(),
      status: "pending",
      attemptCount: 1,
      maximumAttempts: 5,
      challengeId: null,
      challengeSha256: null,
      challengeExpiresAt: null,
      proofSha256: null,
      enrollmentCodeSha256: "8".repeat(64),
      confirmationReceipt: null,
      cloudActivatedAt: null,
      localStagedAt: null,
      consumedAt: null,
      terminalResolutionReceipt: null,
      terminalResolutionReceiptSha256: null,
    };
    const stored = new Set([`key-ceremony:${ceremony.enrollmentId}`]);
    const resolvePreProof = vi.fn(async (query: DeviceKeyCeremonyPreProofResolutionQuery) => ({
      resultVersion: "agng-device-key-pre-proof-resolution-v1" as const,
      status: "terminal_unconsumed" as const,
      querySha256: deviceKeyCeremonyPreProofResolutionQuerySha256(query),
      terminalStatus: "cancelled" as const,
      terminalAt: "2026-07-16T21:02:00.000Z",
    }));

    await expect(
      reconcileDeviceKeyCeremony({
        db: mutableDatabase(ceremony) as never,
        ownerTenantId: tenantId,
        keychainService: "AGNG bridge workflow test",
        keychain: { platform: "darwin", runner: setKeychainRunner(stored) },
        cloud: {
          issueChallenge: async () => {
            throw new Error("not used");
          },
          activate: async () => {
            throw new Error("not used");
          },
          queryConfirmation: async () => {
            throw new Error("not used");
          },
          resolvePreProof,
        },
      }),
    ).resolves.toBe("authoritative_terminal_reconciled");

    expect(resolvePreProof).toHaveBeenCalledOnce();
    expect(stored.size).toBe(0);
    expect(ceremony.status).toBe("cancelled");
    expect(ceremony.localCleanupCompletedAt).toBeInstanceOf(Date);
    expect(ceremony.terminalResolutionReceipt).toMatchObject({
      resultVersion: "agng-device-key-pre-proof-resolution-v1",
      status: "terminal_unconsumed",
    });
  });

  it("rejects enabled operation and holds the shared bridge lock through the ceremony", () => {
    const source = readFileSync(resolve(import.meta.dirname, "../src/device-key-cli.ts"), "utf8");
    const enabledGate = source.indexOf("if (config.enabled)");
    const lock = source.indexOf("lock = await acquireProcessLock(config.lockFile)");
    const reconciliation = source.indexOf(
      "const reconciliation = await reconcileDeviceKeyCeremony",
    );
    const execution = source.indexOf("const confirmation = await executeDeviceKeyCeremony");
    const release = source.indexOf("await lock?.release()");

    expect(enabledGate).toBeGreaterThan(0);
    expect(lock).toBeGreaterThan(enabledGate);
    expect(reconciliation).toBeGreaterThan(lock);
    expect(execution).toBeGreaterThan(reconciliation);
    expect(release).toBeGreaterThan(execution);
  });

  it("arms clipboard cleanup before proof transport and retains durable recovery truth", () => {
    const source = readFileSync(resolve(import.meta.dirname, "../src/device-key-cli.ts"), "utf8");
    const proofBoundary = source.indexOf("async activate({ challenge, proof })");
    const exposureGuard = source.indexOf("sensitiveClipboardExposed = true", proofBoundary);
    const proofWrite = source.indexOf(
      "writeClipboard(canonicalizeJson({ challenge, proof, identitiesMatch: true }))",
      proofBoundary,
    );
    const failureGuard = source.indexOf("if (interactiveCloud?.sensitiveClipboardWasExposed())");
    const retainedMarker = source.indexOf(
      "sensitive clipboard data cleared and durable recovery state retained",
    );

    expect(proofBoundary).toBeGreaterThan(0);
    expect(exposureGuard).toBeGreaterThan(proofBoundary);
    expect(proofWrite).toBeGreaterThan(exposureGuard);
    expect(failureGuard).toBeGreaterThan(0);
    expect(retainedMarker).toBeGreaterThan(failureGuard);
  });
});

function durableChallengeVerifiedCeremony() {
  return {
    tenantId,
    enrollmentId: "123e4567-e89b-42d3-a456-426614174001",
    ceremonyKind: "rotate",
    operationId: "123e4567-e89b-42d3-a456-426614174002",
    authorizationId: "123e4567-e89b-42d3-a456-426614174003",
    authorizationReceiptSha256: "1".repeat(64),
    expectedDeviceRowVersion: 7,
    ownerCommandId: "123e4567-e89b-42d3-a456-426614174004",
    ownerCommandSha256: "2".repeat(64),
    ownerConfirmationSha256: "3".repeat(64),
    publicKeyFingerprint: "4".repeat(64),
    priorPublicKeyFingerprint: "5".repeat(64),
    currentKeyVersion: 3,
    nextKeyVersion: 4,
    protocolVersion: "1.0.0",
    status: "challenge_verified",
    challengeId: "123e4567-e89b-42d3-a456-426614174005",
    challengeSha256: "6".repeat(64),
    proofSha256: "7".repeat(64),
    confirmationReceipt: null,
    localCleanupCompletedAt: null,
    deviceId: "123e4567-e89b-42d3-a456-426614174006",
    updatedAt: new Date("2026-07-16T21:00:00.000Z"),
  };
}

function pendingResult(query: DeviceKeyCeremonyConfirmationQuery): DeviceKeyCeremonyRecoveryResult {
  return {
    resultVersion: "agng-device-key-ceremony-recovery-v1",
    status: "pending",
    querySha256: deviceKeyCeremonyRecoveryQuerySha256(query),
  };
}

function fakeDatabase(ceremonies: Array<Record<string, unknown>>) {
  return {
    query: {
      cloudPairingCeremonies: {
        findFirst: async () => null,
        findMany: async () => ceremonies,
      },
    },
  };
}

function mutableDatabase<T extends Record<string, unknown>>(ceremony: T) {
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
    query: { cloudPairingCeremonies: { findMany: async () => [ceremony] } },
    transaction: async <Result>(callback: (value: typeof transaction) => Promise<Result>) =>
      callback(transaction),
  };
}

function setKeychainRunner(stored: Set<string>): KeychainCommandRunner {
  const account = (args: readonly string[]) => args[args.indexOf("-a") + 1]!;
  const missing = () =>
    new KeychainCommandError({
      exitCode: 44,
      signal: null,
      stderrClassification: "item_not_found",
    });
  return {
    async read(args) {
      if (!stored.has(account(args))) throw missing();
      return "retained-recovery-item";
    },
    async writeSecret() {
      throw new Error("not used");
    },
    async run(args) {
      if (!stored.delete(account(args))) throw missing();
    },
  };
}

function cloudBoundary(
  queryConfirmation: DeviceKeyCeremonyCloudBoundary["queryConfirmation"],
): DeviceKeyCeremonyCloudBoundary {
  return {
    issueChallenge: async () => {
      throw new Error("not used");
    },
    activate: async () => {
      throw new Error("not used");
    },
    resolvePreProof: async () => {
      throw new Error("not used");
    },
    queryConfirmation,
  };
}
