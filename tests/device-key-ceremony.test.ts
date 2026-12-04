import { createHash, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";

import {
  canonicalDeviceKeyCeremonyProofPayload,
  canonicalPriorKeyAuthorizationPayload,
  withDeviceKeyCeremonyAuthorizationChecksum,
  type DeviceKeyCeremonyAuthorizationReceipt,
} from "@agng/cloud-contracts";
import { describe, expect, it } from "vitest";

import {
  beginLocalDeviceKeyCeremony,
  cancelUnconfirmedDeviceKeyCeremony,
  commitLocalDeviceKeyActivation,
  proveDeviceKeyCeremonyChallenge,
  recoverCloudActivatedDeviceKey,
  stageLocalDeviceKeyActivation,
  validateDeviceKeyCeremonyConfirmation,
} from "../src/device-key-ceremony.js";
import {
  generateAndStoreBridgeKey,
  KeychainCommandError,
  publicKeyIdentity,
  readBridgePrivateKey,
  type KeychainCommandRunner,
} from "../src/keychain.js";

const service = "AGNG bridge key ceremony test";
const deviceId = "123e4567-e89b-42d3-a456-426614174000";
const keychain = (runner: KeychainCommandRunner) => ({ platform: "darwin" as const, runner });

function authorization(input: {
  ceremonyKind: "rotate" | "re_pair";
  currentKeyVersion: number;
  priorPublicKeySha256: string;
  commandSha256: string;
  ownerConfirmationSha256: string;
  reasonCode: string;
}): DeviceKeyCeremonyAuthorizationReceipt {
  return withDeviceKeyCeremonyAuthorizationChecksum({
    receiptVersion: "agng-device-key-ceremony-authorization-v1",
    authorizationId: randomUUID(),
    ceremonyId: randomUUID(),
    commandId: randomUUID(),
    commandSha256: input.commandSha256,
    ownerConfirmationSha256: input.ownerConfirmationSha256,
    ceremonyKind: input.ceremonyKind,
    deviceId,
    expectedDeviceRowVersion: 7,
    currentKeyVersion: input.currentKeyVersion,
    nextKeyVersion: input.currentKeyVersion + 1,
    priorPublicKeySha256: input.priorPublicKeySha256,
    reasonCode: input.reasonCode,
    issuedAt: "2026-07-16T17:59:00.000Z",
    expiresAt: "2026-07-16T18:05:00.000Z",
    authorizationRowVersion: 0,
  });
}

describe("owner-confirmed device key ceremony", () => {
  it("proves both current-key authority and possession of a staged next key", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const current = await generateAndStoreBridgeKey({ deviceId, service }, keychain(runner));
    const receipt = authorization({
      ceremonyKind: "rotate",
      currentKeyVersion: 3,
      priorPublicKeySha256: current.publicKeyFingerprint,
      commandSha256: "a".repeat(64),
      ownerConfirmationSha256: "b".repeat(64),
      reasonCode: "owner_confirmed_rotation",
    });
    const ceremony = await beginLocalDeviceKeyCeremony({
      service,
      authorizationReceipt: receipt,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "owner@example.test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: keychain(runner),
    });
    expect(stored.has(deviceId)).toBe(true);
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);
    expect(ceremony.enrollment.nextKeyVersion).toBe(4);

    const {
      oneTimeCode: _code,
      priorKeyAuthorizationSignature,
      ...authorizationFields
    } = ceremony.enrollment;
    void _code;
    expect(
      verify(
        null,
        canonicalPriorKeyAuthorizationPayload(authorizationFields),
        createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: current.publicKey },
          format: "jwk",
        }),
        Buffer.from(priorKeyAuthorizationSignature!, "base64url"),
      ),
    ).toBe(true);

    const challengeBytes = randomBytes(32);
    const challenge = {
      challengeVersion: "agng-device-key-ceremony-challenge-v1" as const,
      protocolVersion: ceremony.enrollment.protocolVersion,
      ceremonyId: ceremony.enrollment.ceremonyId,
      operationId: ceremony.enrollment.operationId,
      challengeId: randomUUID(),
      authorizationId: ceremony.enrollment.authorizationId,
      authorizationReceiptSha256: ceremony.enrollment.authorizationReceiptSha256,
      ceremonyKind: ceremony.enrollment.ceremonyKind,
      deviceId,
      currentKeyVersion: 3,
      nextKeyVersion: 4,
      newPublicKeySha256: ceremony.enrollment.newPublicKeySha256,
      ownerConfirmationSha256: ceremony.enrollment.ownerConfirmationSha256,
      challenge: challengeBytes.toString("base64url"),
      challengeSha256: createHash("sha256").update(challengeBytes).digest("hex"),
      issuedAt: "2026-07-16T18:00:30.000Z",
      expiresAt: "2026-07-16T18:05:00.000Z",
    };
    const proof = await proveDeviceKeyCeremonyChallenge({
      enrollment: ceremony.enrollment,
      challenge,
      service,
      now: new Date("2026-07-16T18:01:00.000Z"),
      keychain: keychain(runner),
    });
    const { oneTimeCode: _proofCode, signature, ...signingFields } = proof;
    void _proofCode;
    expect(
      verify(
        null,
        canonicalDeviceKeyCeremonyProofPayload({ challenge, proof: signingFields }),
        createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: proof.newPublicKey },
          format: "jwk",
        }),
        Buffer.from(signature, "base64url"),
      ),
    ).toBe(true);
  });

  it("keeps the cloud-active key recoverable across a local metadata commit crash", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const current = await generateAndStoreBridgeKey({ deviceId, service }, keychain(runner));
    const receipt = authorization({
      ceremonyKind: "rotate",
      currentKeyVersion: 1,
      priorPublicKeySha256: current.publicKeyFingerprint,
      commandSha256: "c".repeat(64),
      ownerConfirmationSha256: "d".repeat(64),
      reasonCode: "owner_confirmed_rotation",
    });
    const ceremony = await beginLocalDeviceKeyCeremony({
      service,
      authorizationReceipt: receipt,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "owner@example.test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: keychain(runner),
    });
    const confirmation = validateDeviceKeyCeremonyConfirmation({
      enrollment: ceremony.enrollment,
      authorizationReceipt: receipt,
      now: new Date("2026-07-16T18:01:01.000Z"),
      confirmation: {
        resultVersion: "agng-device-key-ceremony-confirmation-v1",
        ceremonyId: ceremony.enrollment.ceremonyId,
        operationId: ceremony.enrollment.operationId,
        authorizationId: ceremony.enrollment.authorizationId,
        authorizationReceiptSha256: ceremony.enrollment.authorizationReceiptSha256,
        ceremonyKind: "rotate",
        deviceId,
        priorKeyVersion: 1,
        activeKeyVersion: 2,
        priorPublicKeySha256: current.publicKeyFingerprint,
        activePublicKeySha256: ceremony.enrollment.newPublicKeySha256,
        ownerConfirmationSha256: ceremony.enrollment.ownerConfirmationSha256,
        expectedDeviceRowVersion: receipt.expectedDeviceRowVersion,
        deviceRowVersion: receipt.expectedDeviceRowVersion + 2,
        outcome: "activated",
        activatedAt: "2026-07-16T18:01:00.000Z",
        requiresSessionRefresh: true,
      },
    });
    await stageLocalDeviceKeyActivation({ confirmation, service, keychain: keychain(runner) });
    expect(
      publicKeyIdentity(
        createPublicKey(await readBridgePrivateKey({ deviceId, service }, keychain(runner))),
      ).publicKeyFingerprint,
    ).toBe(ceremony.enrollment.newPublicKeySha256);
    expect(stored.has(ceremony.rollbackKeychainAccount)).toBe(true);

    await recoverCloudActivatedDeviceKey({
      confirmation,
      service,
      keychain: keychain(runner),
    });
    expect(
      publicKeyIdentity(
        createPublicKey(await readBridgePrivateKey({ deviceId, service }, keychain(runner))),
      ).publicKeyFingerprint,
    ).toBe(ceremony.enrollment.newPublicKeySha256);
    // Both recovery items remain until the exact local device metadata transaction is retried.
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);
    expect(stored.has(ceremony.rollbackKeychainAccount)).toBe(true);

    await commitLocalDeviceKeyActivation({
      confirmation,
      service,
      keychain: keychain(runner),
    });
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(false);
    expect(stored.has(ceremony.rollbackKeychainAccount)).toBe(false);
  });

  it("supports explicit recovery re-pair without pretending the missing old key signed it", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const receipt = authorization({
      ceremonyKind: "re_pair",
      currentKeyVersion: 7,
      priorPublicKeySha256: "e".repeat(64),
      commandSha256: "f".repeat(64),
      ownerConfirmationSha256: "1".repeat(64),
      reasonCode: "owner_confirmed_repair",
    });
    const ceremony = await beginLocalDeviceKeyCeremony({
      service,
      authorizationReceipt: receipt,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "owner@example.test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: keychain(runner),
    });
    expect(ceremony.enrollment.priorKeyAuthorizationSignature).toBeUndefined();
    const confirmation = validateDeviceKeyCeremonyConfirmation({
      enrollment: ceremony.enrollment,
      authorizationReceipt: receipt,
      now: new Date("2026-07-16T18:01:01.000Z"),
      confirmation: {
        resultVersion: "agng-device-key-ceremony-confirmation-v1",
        ceremonyId: ceremony.enrollment.ceremonyId,
        operationId: ceremony.enrollment.operationId,
        authorizationId: ceremony.enrollment.authorizationId,
        authorizationReceiptSha256: ceremony.enrollment.authorizationReceiptSha256,
        ceremonyKind: "re_pair",
        deviceId,
        priorKeyVersion: 7,
        activeKeyVersion: 8,
        priorPublicKeySha256: "e".repeat(64),
        activePublicKeySha256: ceremony.enrollment.newPublicKeySha256,
        ownerConfirmationSha256: ceremony.enrollment.ownerConfirmationSha256,
        expectedDeviceRowVersion: receipt.expectedDeviceRowVersion,
        deviceRowVersion: receipt.expectedDeviceRowVersion + 1,
        outcome: "idempotent",
        activatedAt: "2026-07-16T18:01:00.000Z",
        requiresSessionRefresh: true,
      },
    });
    await stageLocalDeviceKeyActivation({ confirmation, service, keychain: keychain(runner) });
    await stageLocalDeviceKeyActivation({ confirmation, service, keychain: keychain(runner) });
    await commitLocalDeviceKeyActivation({ confirmation, service, keychain: keychain(runner) });
    expect(stored.has(deviceId)).toBe(true);
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(false);
  });

  it.each(["rotate", "re_pair"] as const)(
    "fails closed on %s read and cleanup errors while allowing exact absence",
    async (ceremonyKind) => {
      const stored = new Map<string, string>();
      const baseRunner = memoryRunner(stored);
      const current =
        ceremonyKind === "rotate"
          ? await generateAndStoreBridgeKey({ deviceId, service }, keychain(baseRunner))
          : undefined;
      const priorPublicKeySha256 = current?.publicKeyFingerprint ?? "e".repeat(64);
      const receipt = authorization({
        ceremonyKind,
        currentKeyVersion: 7,
        priorPublicKeySha256,
        commandSha256: "8".repeat(64),
        ownerConfirmationSha256: "9".repeat(64),
        reasonCode:
          ceremonyKind === "rotate" ? "owner_confirmed_rotation" : "owner_confirmed_repair",
      });
      const ceremony = await beginLocalDeviceKeyCeremony({
        service,
        authorizationReceipt: receipt,
        buildIdentity: "agng-test-build-0001",
        localDisplayIdentity: "owner@example.test",
        now: new Date("2026-07-16T18:00:00.000Z"),
        keychain: keychain(baseRunner),
      });
      const confirmation = validateDeviceKeyCeremonyConfirmation({
        enrollment: ceremony.enrollment,
        authorizationReceipt: receipt,
        now: new Date("2026-07-16T18:01:01.000Z"),
        confirmation: {
          resultVersion: "agng-device-key-ceremony-confirmation-v1",
          ceremonyId: ceremony.enrollment.ceremonyId,
          operationId: ceremony.enrollment.operationId,
          authorizationId: ceremony.enrollment.authorizationId,
          authorizationReceiptSha256: ceremony.enrollment.authorizationReceiptSha256,
          ceremonyKind,
          deviceId,
          priorKeyVersion: 7,
          activeKeyVersion: 8,
          priorPublicKeySha256,
          activePublicKeySha256: ceremony.enrollment.newPublicKeySha256,
          ownerConfirmationSha256: ceremony.enrollment.ownerConfirmationSha256,
          expectedDeviceRowVersion: receipt.expectedDeviceRowVersion,
          deviceRowVersion: receipt.expectedDeviceRowVersion + (ceremonyKind === "rotate" ? 2 : 1),
          outcome: "activated",
          activatedAt: "2026-07-16T18:01:00.000Z",
          requiresSessionRefresh: true,
        },
      });
      const deniedReadRunner: KeychainCommandRunner = {
        ...baseRunner,
        async read(args) {
          if (argumentAfter(args, "-a") === deviceId) {
            throw new KeychainCommandError({
              exitCode: 36,
              signal: null,
              stderrClassification: "other",
            });
          }
          return baseRunner.read(args);
        },
      };
      await expect(
        stageLocalDeviceKeyActivation({
          confirmation,
          service,
          keychain: keychain(deniedReadRunner),
        }),
      ).rejects.toThrow(/could not be read/u);

      await stageLocalDeviceKeyActivation({
        confirmation,
        service,
        keychain: keychain(baseRunner),
      });
      const deniedCleanupRunner: KeychainCommandRunner = {
        ...baseRunner,
        async run() {
          throw new KeychainCommandError({
            exitCode: 36,
            signal: null,
            stderrClassification: "other",
          });
        },
      };
      const cleanupError = await commitLocalDeviceKeyActivation({
        confirmation,
        service,
        keychain: keychain(deniedCleanupRunner),
      }).catch((error: unknown) => error);
      expect(cleanupError).toBeInstanceOf(AggregateError);
      expect(cleanupError).toMatchObject({
        message: "The device-key activation committed, but Keychain cleanup is required.",
      });
      expect((cleanupError as AggregateError).errors).toHaveLength(2);
      expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);

      await expect(
        commitLocalDeviceKeyActivation({
          confirmation,
          service,
          keychain: keychain(baseRunner),
        }),
      ).resolves.toBeUndefined();
      await expect(
        commitLocalDeviceKeyActivation({
          confirmation,
          service,
          keychain: keychain(baseRunner),
        }),
      ).resolves.toBeUndefined();
      await expect(
        cancelUnconfirmedDeviceKeyCeremony({
          ceremonyId: ceremony.enrollment.ceremonyId,
          service,
          keychain: keychain(baseRunner),
        }),
      ).resolves.toBeUndefined();
      await expect(
        cancelUnconfirmedDeviceKeyCeremony({
          ceremonyId: ceremony.enrollment.ceremonyId,
          service,
          keychain: keychain(deniedCleanupRunner),
        }),
      ).rejects.toThrow(/could not be removed/u);
    },
  );
});

function memoryRunner(stored: Map<string, string>): KeychainCommandRunner {
  return {
    async read(args) {
      const value = stored.get(argumentAfter(args, "-a"));
      if (!value) throw itemNotFoundCommandError();
      return value;
    },
    async writeSecret(args, secret) {
      stored.set(argumentAfter(args, "-a"), Buffer.from(secret).toString("utf8"));
    },
    async run(args) {
      if (!stored.delete(argumentAfter(args, "-a"))) throw itemNotFoundCommandError();
    },
  };
}

function itemNotFoundCommandError(): KeychainCommandError {
  return new KeychainCommandError({
    exitCode: 44,
    signal: null,
    stderrClassification: "item_not_found",
  });
}

function argumentAfter(args: readonly string[], flag: string): string {
  const index = args.indexOf(flag);
  const value = args[index + 1];
  if (index < 0 || !value) throw new Error(`missing ${flag}`);
  return value;
}
