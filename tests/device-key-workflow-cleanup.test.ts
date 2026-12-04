import { randomUUID } from "node:crypto";

import { withDeviceKeyCeremonyAuthorizationChecksum } from "@agng/cloud-contracts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { executeDeviceKeyCeremony } from "../src/device-key-workflow.js";
import { KeychainCommandError, type KeychainCommandRunner } from "../src/keychain.js";

const activationStore = vi.hoisted(() => ({
  commitCloudActivatedDeviceKeyMetadata: vi.fn(),
  markCloudActivatedDeviceKeyStaged: vi.fn(),
  markConsumedDeviceKeyCleanupCompleted: vi.fn(),
  markDeviceKeyCeremonyChallengeRequestExposed: vi.fn(),
  markPreProofTerminalDeviceKeyCleanupCompleted: vi.fn(),
  markTerminalDeviceKeyCleanupCompleted: vi.fn(),
  markUnsubmittedDeviceKeyCleanupCompleted: vi.fn(),
  persistCloudActivatedDeviceKeyReceipt: vi.fn(),
  persistDeviceKeyCeremonyChallenge: vi.fn(),
  persistDeviceKeyCeremonyProofDigest: vi.fn(),
  persistDeviceKeyCeremonyPreflight: vi.fn(),
  recoverLatestCloudActivatedDeviceKey: vi.fn(),
}));

vi.mock("../src/device-key-activation-store.js", () => activationStore);

const tenantId = "123e4567-e89b-42d3-a456-426614174000";
const actorUserId = "123e4567-e89b-42d3-a456-426614174001";
const deviceId = "123e4567-e89b-42d3-a456-426614174002";
const commandId = "123e4567-e89b-42d3-a456-426614174003";

describe("device-key workflow cleanup truthfulness", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    activationStore.persistDeviceKeyCeremonyPreflight.mockResolvedValue(undefined);
    activationStore.markUnsubmittedDeviceKeyCleanupCompleted.mockImplementation(
      async (input: { cleanupRecoveryItems: () => Promise<void> }) => input.cleanupRecoveryItems(),
    );
  });

  it("aggregates a preflight failure with denied temporary-key cleanup", async () => {
    const primary = new Error("durable preflight failed");
    activationStore.persistDeviceKeyCeremonyPreflight.mockRejectedValue(primary);
    const stored = new Map<string, string>();
    const runner = cleanupDeniedRunner(stored);

    const error = await executeDeviceKeyCeremony(
      workflowInput(runner, {
        issueChallenge: vi.fn(),
        activate: vi.fn(),
        resolvePreProof: vi.fn(),
        queryConfirmation: vi.fn(),
      }),
    ).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(AggregateError);
    expect(error).toMatchObject({
      message: "The device-key preflight failed and temporary Keychain cleanup is required.",
    });
    expect((error as AggregateError).errors[0]).toBe(primary);
    expect((error as AggregateError).errors[1]).toBeInstanceOf(Error);
    expect(activationStore.markUnsubmittedDeviceKeyCleanupCompleted).toHaveBeenCalledOnce();
    expect(stored.size).toBe(1);
  });

  it("retains the staged key when an ambiguous preflight commit cannot be locked", async () => {
    const primary = new Error("durable preflight response lost");
    const lockFailure = new Error("durable preflight row unavailable");
    activationStore.persistDeviceKeyCeremonyPreflight.mockRejectedValue(primary);
    activationStore.markUnsubmittedDeviceKeyCleanupCompleted.mockRejectedValue(lockFailure);
    const stored = new Map<string, string>();
    const runner = cleanupDeniedRunner(stored);

    const error = await executeDeviceKeyCeremony(
      workflowInput(runner, {
        issueChallenge: vi.fn(),
        activate: vi.fn(),
        resolvePreProof: vi.fn(),
        queryConfirmation: vi.fn(),
      }),
    ).catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(AggregateError);
    expect((error as AggregateError).errors).toEqual([primary, lockFailure]);
    expect(stored.size).toBe(1);
  });

  it("retains the staged key after challenge transport exposure instead of attempting cleanup", async () => {
    const primary = new Error("challenge transport failed");
    const stored = new Map<string, string>();
    const runner = cleanupDeniedRunner(stored);

    const error = await executeDeviceKeyCeremony(
      workflowInput(runner, {
        issueChallenge: vi.fn().mockRejectedValue(primary),
        activate: vi.fn(),
        resolvePreProof: vi.fn(),
        queryConfirmation: vi.fn(),
      }),
    ).catch((caught: unknown) => caught);

    expect(error).toBe(primary);
    expect(activationStore.markUnsubmittedDeviceKeyCleanupCompleted).not.toHaveBeenCalled();
    expect(stored.size).toBe(1);
  });
});

function workflowInput(
  runner: KeychainCommandRunner,
  cloud: Parameters<typeof executeDeviceKeyCeremony>[0]["cloud"],
): Parameters<typeof executeDeviceKeyCeremony>[0] {
  return {
    db: {} as never,
    ownerTenantId: tenantId,
    actorUserId,
    ownerCommandId: commandId,
    authorizationReceipt: withDeviceKeyCeremonyAuthorizationChecksum({
      receiptVersion: "agng-device-key-ceremony-authorization-v1",
      authorizationId: randomUUID(),
      ceremonyId: randomUUID(),
      commandId,
      commandSha256: "a".repeat(64),
      ownerConfirmationSha256: "b".repeat(64),
      ceremonyKind: "re_pair",
      deviceId,
      expectedDeviceRowVersion: 7,
      currentKeyVersion: 3,
      nextKeyVersion: 4,
      priorPublicKeySha256: "c".repeat(64),
      reasonCode: "owner_confirmed_repair",
      issuedAt: new Date(Date.now() - 60_000).toISOString(),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      authorizationRowVersion: 0,
    }),
    buildIdentity: "agng-test-build-0001",
    localDisplayIdentity: "owner@example.test",
    keychainService: "AGNG bridge workflow cleanup test",
    cloud,
    keychain: { platform: "darwin", runner },
  };
}

function cleanupDeniedRunner(stored: Map<string, string>): KeychainCommandRunner {
  return {
    async read(args) {
      const value = stored.get(argumentAfter(args, "-a"));
      if (!value) {
        throw new KeychainCommandError({
          exitCode: 44,
          signal: null,
          stderrClassification: "item_not_found",
        });
      }
      return value;
    },
    async writeSecret(args, secret) {
      stored.set(argumentAfter(args, "-a"), Buffer.from(secret).toString("utf8"));
    },
    async run() {
      throw new KeychainCommandError({
        exitCode: 36,
        signal: null,
        stderrClassification: "other",
      });
    },
  };
}

function argumentAfter(args: readonly string[], flag: string): string {
  const index = args.indexOf(flag);
  const value = args[index + 1];
  if (index < 0 || !value) throw new Error(`missing ${flag}`);
  return value;
}
