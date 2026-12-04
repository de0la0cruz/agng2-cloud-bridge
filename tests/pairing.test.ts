import { createHash, createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";

import { describe, expect, it } from "vitest";

import { KeychainCommandError, type KeychainCommandRunner } from "../src/keychain.js";
import {
  beginLocalPairing,
  cancelLocalPairingKey,
  commitLocalPairingKey,
  finalizeLocalPairingKey,
  pairingChallengePayload,
  provePairingChallenge,
  stageLocalPairingKey,
  validatePairingConfirmation,
} from "../src/pairing.js";

describe("one-use local pairing seam", () => {
  it.each([
    ["short", "short"],
    ["129-character", "x".repeat(129)],
  ])("rejects a %s display identity before storing a key", async (_label, localDisplayIdentity) => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);

    await expect(
      beginLocalPairing({
        service: "AGNG bridge pairing identity validation test",
        buildIdentity: "agng-test-build-0001",
        localDisplayIdentity,
        now: new Date("2026-07-16T18:00:00.000Z"),
        keychain: { platform: "darwin", runner },
      }),
    ).rejects.toThrow();
    expect(stored.size).toBe(0);
  });

  it.each([
    ["key version 0", { keyVersion: 0 }],
    ["undersized build identity", { buildIdentity: "short" }],
    ["129-character build identity", { buildIdentity: "x".repeat(129) }],
  ])("rejects %s before storing a key", async (_label, invalidInput) => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);

    await expect(
      beginLocalPairing({
        service: "AGNG bridge pairing enrollment validation test",
        buildIdentity: "agng-test-build-0001",
        localDisplayIdentity: "Owner Station test",
        now: new Date("2026-07-16T18:00:00.000Z"),
        keychain: { platform: "darwin", runner },
        ...invalidInput,
      }),
    ).rejects.toThrow();
    expect(stored.size).toBe(0);
  });

  it("stores the private key only in Keychain and proves a fresh cloud challenge", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const ceremony = await beginLocalPairing({
      service: "AGNG bridge pairing test",
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner },
    });
    expect(ceremony.enrollment.oneTimeCode).toHaveLength(43);
    expect(ceremony.enrollmentCodeSha256).toMatch(/^[a-f0-9]{64}$/u);
    expect(ceremony).not.toHaveProperty("privateKey");
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);

    const deviceId = ceremony.enrollment.deviceId;
    const challengeBytes = randomBytes(32);
    const challenge = {
      protocolVersion: "1.0.0",
      enrollmentId: ceremony.enrollment.enrollmentId,
      challengeId: randomUUID(),
      deviceId,
      keyVersion: ceremony.enrollment.keyVersion,
      challenge: challengeBytes.toString("base64url"),
      challengeSha256: createHash("sha256").update(challengeBytes).digest("hex"),
      issuedAt: "2026-07-16T18:00:30.000Z",
      expiresAt: "2026-07-16T18:05:00.000Z",
    };
    const proof = await provePairingChallenge({
      challenge,
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId,
      oneTimeCode: ceremony.enrollment.oneTimeCode,
      service: "AGNG bridge pairing test",
      now: new Date("2026-07-16T18:01:00.000Z"),
      keychain: { platform: "darwin", runner },
    });
    expect(Buffer.from(ceremony.enrollment.publicKey, "base64url")).toHaveLength(32);
    const publicKey = createPublicKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: ceremony.enrollment.publicKey,
      },
      format: "jwk",
    });
    const { oneTimeCode: _code, signature: _signature, ...signingFields } = proof;
    void _code;
    void _signature;
    expect(
      verify(
        null,
        pairingChallengePayload(challenge, signingFields),
        publicKey,
        Buffer.from(proof.signature, "base64url"),
      ),
    ).toBe(true);

    await finalizeLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId,
      service: "AGNG bridge pairing test",
      keychain: { platform: "darwin", runner },
    });
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(false);
    expect(stored.has(deviceId)).toBe(true);
    await expect(
      finalizeLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        deviceId,
        service: "AGNG bridge pairing test",
        keychain: { platform: "darwin", runner },
      }),
    ).resolves.toBeUndefined();
  });

  it("retains the enrollment key until the receipt-backed local database commit can be recovered", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const service = "AGNG bridge pairing crash recovery test";
    const ceremony = await beginLocalPairing({
      service,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner },
    });

    await stageLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId: ceremony.enrollment.deviceId,
      service,
      expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
      keychain: { platform: "darwin", runner },
    });
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);
    expect(stored.has(ceremony.enrollment.deviceId)).toBe(true);

    // Simulates process restart after Keychain staging but before the local database transaction.
    await stageLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId: ceremony.enrollment.deviceId,
      service,
      expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
      keychain: { platform: "darwin", runner },
    });
    await commitLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId: ceremony.enrollment.deviceId,
      service,
      expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
      keychain: { platform: "darwin", runner },
    });
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(false);
    expect(stored.has(ceremony.enrollment.deviceId)).toBe(true);
  });

  it("rejects a hostile temporary key before inspecting or writing the live account", async () => {
    const stored = new Map<string, string>();
    const baseRunner = memoryRunner(stored);
    const service = "AGNG bridge pairing hostile temporary key test";
    const expectedCeremony = await beginLocalPairing({
      service,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner: baseRunner },
    });
    const hostileCeremony = await beginLocalPairing({
      service,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner: baseRunner },
    });
    stored.set(
      expectedCeremony.temporaryKeychainAccount,
      stored.get(hostileCeremony.temporaryKeychainAccount)!,
    );

    const liveAccount = expectedCeremony.enrollment.deviceId;
    const liveAccesses: string[] = [];
    const guardedRunner: KeychainCommandRunner = {
      async read(args) {
        if (argumentAfter(args, "-a") === liveAccount) liveAccesses.push("read");
        return baseRunner.read(args);
      },
      async writeSecret(args, secret) {
        if (argumentAfter(args, "-a") === liveAccount) liveAccesses.push("write");
        await baseRunner.writeSecret(args, secret);
      },
      async run(args) {
        if (argumentAfter(args, "-a") === liveAccount) liveAccesses.push("remove");
        await baseRunner.run(args);
      },
    };

    await expect(
      stageLocalPairingKey({
        enrollmentId: expectedCeremony.enrollment.enrollmentId,
        deviceId: liveAccount,
        service,
        expectedPublicKeySha256: expectedCeremony.enrollment.publicKeySha256,
        keychain: { platform: "darwin", runner: guardedRunner },
      }),
    ).rejects.toThrow(/temporary pairing key does not match/u);
    expect(liveAccesses).toEqual([]);
    expect(stored.has(liveAccount)).toBe(false);
    expect(stored.has(expectedCeremony.temporaryKeychainAccount)).toBe(true);
  });

  it("treats only an absent temporary item as idempotent and surfaces cleanup failures", async () => {
    const stored = new Map<string, string>();
    const baseRunner = memoryRunner(stored);
    const service = "AGNG bridge pairing cleanup test";
    const ceremony = await beginLocalPairing({
      service,
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner: baseRunner },
    });
    const deniedReadRunner: KeychainCommandRunner = {
      ...baseRunner,
      async read() {
        throw new KeychainCommandError({
          exitCode: 36,
          signal: null,
          stderrClassification: "other",
        });
      },
    };
    await expect(
      stageLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        deviceId: ceremony.enrollment.deviceId,
        service,
        expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
        keychain: { platform: "darwin", runner: deniedReadRunner },
      }),
    ).rejects.toThrow(/could not be read/u);
    await stageLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      deviceId: ceremony.enrollment.deviceId,
      service,
      expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
      keychain: { platform: "darwin", runner: baseRunner },
    });
    const deniedRunner: KeychainCommandRunner = {
      ...baseRunner,
      async run() {
        throw new KeychainCommandError({
          exitCode: 36,
          signal: null,
          stderrClassification: "other",
        });
      },
    };

    await expect(
      commitLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        deviceId: ceremony.enrollment.deviceId,
        service,
        expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
        keychain: { platform: "darwin", runner: deniedRunner },
      }),
    ).rejects.toThrow(/could not be removed/u);
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(true);

    stored.delete(ceremony.temporaryKeychainAccount);
    await expect(
      commitLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        deviceId: ceremony.enrollment.deviceId,
        service,
        expectedPublicKeySha256: ceremony.enrollment.publicKeySha256,
        keychain: { platform: "darwin", runner: baseRunner },
      }),
    ).resolves.toBeUndefined();
    await expect(
      cancelLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        service,
        keychain: { platform: "darwin", runner: baseRunner },
      }),
    ).resolves.toBeUndefined();
    await expect(
      cancelLocalPairingKey({
        enrollmentId: ceremony.enrollment.enrollmentId,
        service,
        keychain: { platform: "darwin", runner: deniedRunner },
      }),
    ).rejects.toThrow(/could not be removed/u);
  });

  it("accepts only the exact redacted confirmation receipt and cleans an aborted temporary key", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const ceremony = await beginLocalPairing({
      service: "AGNG bridge pairing test",
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner },
    });
    const receipt = {
      deviceId: ceremony.enrollment.deviceId,
      keyVersion: ceremony.enrollment.keyVersion,
      publicKeySha256: ceremony.enrollment.publicKeySha256,
      status: "active",
      pairedAt: "2026-07-16T18:01:00.000Z",
    };
    expect(
      validatePairingConfirmation({
        confirmation: receipt,
        enrollment: ceremony.enrollment,
        now: new Date("2026-07-16T18:01:01.000Z"),
      }).deviceId,
    ).toBe(ceremony.enrollment.deviceId);
    expect(() =>
      validatePairingConfirmation({
        confirmation: { ...receipt, oneTimeCode: ceremony.enrollment.oneTimeCode },
        enrollment: ceremony.enrollment,
        now: new Date("2026-07-16T18:01:01.000Z"),
      }),
    ).toThrow(/unexpected fields/u);
    expect(() =>
      validatePairingConfirmation({
        confirmation: { ...receipt, pairedAt: "2026-07-16T18:10:00.001Z" },
        enrollment: ceremony.enrollment,
        now: new Date("2026-07-16T18:11:00.000Z"),
      }),
    ).toThrow(/does not match/u);
    await cancelLocalPairingKey({
      enrollmentId: ceremony.enrollment.enrollmentId,
      service: "AGNG bridge pairing test",
      keychain: { platform: "darwin", runner },
    });
    expect(stored.has(ceremony.temporaryKeychainAccount)).toBe(false);
  });

  it("refuses an expired or cross-enrollment challenge before signing", async () => {
    const stored = new Map<string, string>();
    const runner = memoryRunner(stored);
    const ceremony = await beginLocalPairing({
      service: "AGNG bridge pairing test",
      buildIdentity: "agng-test-build-0001",
      localDisplayIdentity: "Owner Station test",
      now: new Date("2026-07-16T18:00:00.000Z"),
      keychain: { platform: "darwin", runner },
    });
    const challengeBytes = randomBytes(32);
    const base = {
      protocolVersion: "1.0.0",
      enrollmentId: ceremony.enrollment.enrollmentId,
      challengeId: randomUUID(),
      deviceId: ceremony.enrollment.deviceId,
      keyVersion: ceremony.enrollment.keyVersion,
      challenge: challengeBytes.toString("base64url"),
      challengeSha256: createHash("sha256").update(challengeBytes).digest("hex"),
      issuedAt: "2026-07-16T18:00:30.000Z",
      expiresAt: "2026-07-16T18:02:00.000Z",
    };
    await expect(
      provePairingChallenge({
        challenge: base,
        enrollmentId: randomUUID(),
        deviceId: ceremony.enrollment.deviceId,
        oneTimeCode: ceremony.enrollment.oneTimeCode,
        service: "AGNG bridge pairing test",
        now: new Date("2026-07-16T18:01:00.000Z"),
        keychain: { platform: "darwin", runner },
      }),
    ).rejects.toThrow(/another enrollment/u);
    await expect(
      provePairingChallenge({
        challenge: base,
        enrollmentId: ceremony.enrollment.enrollmentId,
        deviceId: ceremony.enrollment.deviceId,
        oneTimeCode: ceremony.enrollment.oneTimeCode,
        service: "AGNG bridge pairing test",
        now: new Date("2026-07-16T18:03:00.000Z"),
        keychain: { platform: "darwin", runner },
      }),
    ).rejects.toThrow(/expired/u);
  });
});

function memoryRunner(stored: Map<string, string>): KeychainCommandRunner {
  return {
    async read(args) {
      const account = argumentAfter(args, "-a");
      const value = stored.get(account);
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
