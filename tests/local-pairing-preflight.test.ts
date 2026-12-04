import { describe, expect, it } from "vitest";
import { CLOUD_PROTOCOL_VERSION, sha256Hex } from "@agng/cloud-contracts";

import {
  assertExactCompletedPairingState,
  buildInitialPairingResolutionQuery,
  ensureLocalPairingPreflight,
  isExactSensitiveInitialPairingClipboardPayload,
  parseRecoverablePairingConfirmation,
  parseExactInitialPairingResolution,
  reconcileInitialPairingRecovery,
  requireActiveLocalPairingOwner,
  type LocalPairingPreflightStore,
  type LocalPairingSettingsSnapshot,
} from "../src/local-pairing-preflight.js";

const TENANT_ID = "00000000-0000-4000-8000-000000000001";
const OWNER_USER_ID = "owner-user";

describe("local pairing preflight", () => {
  it("builds a stable exact initial-pairing recovery identity", () => {
    const enrollmentId = "00000000-0000-4000-8000-000000000011";
    expect(
      buildInitialPairingResolutionQuery({
        enrollmentId,
        deviceId: "00000000-0000-4000-8000-000000000012",
        keyVersion: 1,
        publicKeySha256: "a".repeat(64),
      }),
    ).toEqual({
      queryVersion: "agng-initial-pairing-resolution-query-v1",
      action: "inspect",
      requestId: enrollmentId,
      enrollmentId,
      deviceId: "00000000-0000-4000-8000-000000000012",
      keyVersion: 1,
      publicKeySha256: "a".repeat(64),
    });
  });

  it("accepts terminal deletion authority only for the exact durable identity", () => {
    const identity = {
      enrollmentId: "00000000-0000-4000-8000-000000000011",
      deviceId: "00000000-0000-4000-8000-000000000012",
      keyVersion: 1,
      publicKeySha256: "a".repeat(64),
    } as const;
    const result = {
      resultVersion: "agng-initial-pairing-resolution-v1",
      outcome: "terminal_unconsumed",
      requestId: identity.enrollmentId,
      ...identity,
      cancellationReceipt: {
        receiptVersion: "agng-initial-pairing-cancellation-v1",
        outcome: "terminal_unconsumed",
        reason: "cancelled_before_consumption",
        requestId: identity.enrollmentId,
        ...identity,
        cancelledAt: "2026-07-19T12:00:00.000Z",
      },
    } as const;
    expect(parseExactInitialPairingResolution(result, identity)?.outcome).toBe(
      "terminal_unconsumed",
    );
    expect(
      parseExactInitialPairingResolution(result, {
        ...identity,
        deviceId: "00000000-0000-4000-8000-000000000013",
      }),
    ).toBeUndefined();
    expect(
      parseExactInitialPairingResolution({ ...result, localClockExpired: true }, identity),
    ).toBeUndefined();
  });

  it("recognizes only this ceremony's exact enrollment or proof as sensitive clipboard data", () => {
    const publicKeyBytes = Buffer.alloc(32, 7);
    const publicKey = publicKeyBytes.toString("base64url");
    const oneTimeCode = "ExactPairingCode_1234567890";
    const enrollment = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      enrollmentId: "00000000-0000-4000-8000-000000000021",
      deviceId: "00000000-0000-4000-8000-000000000022",
      oneTimeCode,
      expiresAt: "2026-07-19T12:10:00.000Z",
      localDisplayIdentity: "owner@example.test",
      publicKeyAlgorithm: "Ed25519",
      publicKey,
      publicKeySha256: sha256Hex(publicKeyBytes),
      keyVersion: 1,
      buildIdentity: "agng-sensitive-clipboard-test",
    } as const;
    const identity = {
      enrollmentId: enrollment.enrollmentId,
      deviceId: enrollment.deviceId,
      keyVersion: 1,
      publicKeySha256: enrollment.publicKeySha256,
      enrollmentCodeSha256: sha256Hex(oneTimeCode),
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      buildIdentity: enrollment.buildIdentity,
      expiresAt: new Date(enrollment.expiresAt),
    };
    const proof = {
      protocolVersion: CLOUD_PROTOCOL_VERSION,
      enrollmentId: enrollment.enrollmentId,
      challengeId: "00000000-0000-4000-8000-000000000023",
      deviceId: enrollment.deviceId,
      keyVersion: 1,
      publicKey,
      publicKeySha256: enrollment.publicKeySha256,
      proofTimestamp: "2026-07-19T12:01:00.000Z",
      oneTimeCode,
      signature: Buffer.alloc(64, 9).toString("base64url"),
    };

    expect(isExactSensitiveInitialPairingClipboardPayload(enrollment, identity)).toBe(true);
    expect(isExactSensitiveInitialPairingClipboardPayload(proof, identity)).toBe(true);
    expect(
      isExactSensitiveInitialPairingClipboardPayload(
        { ...enrollment, oneTimeCode: "DifferentPairingCode_123456" },
        identity,
      ),
    ).toBe(false);
    expect(
      isExactSensitiveInitialPairingClipboardPayload({ unrelated: "preserve me" }, identity),
    ).toBe(false);
  });

  it("creates and verifies the exact owner-attributed fail-closed defaults", async () => {
    const events: string[] = [];
    let settings: LocalPairingSettingsSnapshot | undefined;
    const store = memoryStore({
      ownerUserIds: [OWNER_USER_ID],
      onList: () => events.push("owners"),
      onListDevices: () => events.push("devices"),
      onCreate: (tenantId, ownerUserId) => {
        events.push("settings-create");
        expect({ tenantId, ownerUserId }).toEqual({
          tenantId: TENANT_ID,
          ownerUserId: OWNER_USER_ID,
        });
        settings = failClosedSettings(ownerUserId);
      },
      findSettings: () => {
        events.push("settings-read");
        return settings;
      },
    });

    await expect(ensureLocalPairingPreflight(store, TENANT_ID)).resolves.toEqual({
      ownerUserId: OWNER_USER_ID,
    });
    expect(events).toEqual(["owners", "devices", "settings-create", "settings-read"]);
  });

  for (const ownerUserIds of [[], ["owner-one", "owner-two"]] as const) {
    it(`rejects a non-unique active owner set before any settings mutation: ${JSON.stringify(ownerUserIds)}`, async () => {
      let createCalls = 0;
      const store = memoryStore({
        ownerUserIds,
        onCreate: () => {
          createCalls += 1;
        },
      });

      await expect(ensureLocalPairingPreflight(store, TENANT_ID)).rejects.toThrow(
        "Pairing requires exactly one active local workspace owner.",
      );
      expect(createCalls).toBe(0);
    });
  }

  it("rejects a missing settings row after the idempotent insert", async () => {
    const store = memoryStore({ ownerUserIds: [OWNER_USER_ID] });
    await expect(ensureLocalPairingPreflight(store, TENANT_ID)).rejects.toThrow(
      "Fail-closed local Cloud Control settings could not be established.",
    );
  });

  it("rejects an existing tenant device before any settings mutation", async () => {
    let createCalls = 0;
    const store = memoryStore({
      ownerUserIds: [OWNER_USER_ID],
      deviceIds: ["00000000-0000-4000-8000-000000000002"],
      onCreate: () => {
        createCalls += 1;
      },
    });

    await expect(ensureLocalPairingPreflight(store, TENANT_ID)).rejects.toThrow(
      "Initial pairing requires no existing local bridge device",
    );
    expect(createCalls).toBe(0);
  });

  it.each([
    ["wrong owner provenance", { updatedByUserId: "another-owner" }],
    ["extension enabled", { extensionEnabled: true }],
    ["intake open", { intakePaused: false }],
    ["maintenance writable", { maintenanceReadOnly: false }],
    ["provider spend open", { providerSpendPaused: false }],
    ["bridge enabled", { bridgeEnabled: true }],
    ["bridge active", { bridgeStatus: "online" }],
    ["open registration", { identityRegistrationMode: "open" }],
    ["station online", { stationStatus: "online" }],
    ["wrong protocol", { protocolVersion: "9.9.9" }],
  ] as const)("rejects preexisting settings with %s", async (_label, override) => {
    const store = memoryStore({
      ownerUserIds: [OWNER_USER_ID],
      findSettings: () => ({ ...failClosedSettings(OWNER_USER_ID), ...override }),
    });

    await expect(ensureLocalPairingPreflight(store, TENANT_ID)).rejects.toThrow(
      "Local Cloud Control settings are not in the owner-attributed fail-closed pairing state",
    );
  });

  it("propagates a database failure before settings or key work can begin", async () => {
    let createCalls = 0;
    const store: LocalPairingPreflightStore = {
      listActiveOwnerUserIds: async () => {
        throw new Error("database unavailable");
      },
      listLocalBridgeDeviceIds: async () => [],
      createFailClosedSettings: async () => {
        createCalls += 1;
      },
      findSettings: async () => undefined,
    };

    await expect(ensureLocalPairingPreflight(store, TENANT_ID)).rejects.toThrow(
      "database unavailable",
    );
    expect(createCalls).toBe(0);
  });

  it("reconciles a consumed receipt as verification and cleanup only", async () => {
    const events: string[] = [];
    const result = await reconcileInitialPairingRecovery("consumed", {
      stageKey: async () => {
        events.push("stage");
      },
      markLocalStaged: async () => {
        events.push("mark-staged");
      },
      commitMetadata: async () => {
        events.push("commit-metadata");
      },
      verifyConsumedMetadata: async () => {
        events.push("verify-consumed");
      },
      cleanupTemporaryKey: async () => {
        events.push("cleanup-key");
      },
    });

    expect(result).toBe("cleanup_reconciled");
    expect(events).toEqual(["verify-consumed", "cleanup-key"]);
  });

  it.each([
    ["paired", ["stage", "mark-staged", "commit-metadata", "cleanup-key"]],
    ["local_staged", ["stage", "commit-metadata", "cleanup-key"]],
  ] as const)(
    "recovers %s metadata before deleting the temporary key",
    async (status, expected) => {
      const events: string[] = [];
      const result = await reconcileInitialPairingRecovery(status, {
        stageKey: async () => {
          events.push("stage");
        },
        markLocalStaged: async () => {
          events.push("mark-staged");
        },
        commitMetadata: async () => {
          events.push("commit-metadata");
        },
        verifyConsumedMetadata: async () => {
          events.push("verify-consumed");
        },
        cleanupTemporaryKey: async () => {
          events.push("cleanup-key");
        },
      });

      expect(result).toBe("metadata_recovered");
      expect(events).toEqual(expected);
    },
  );

  it("does not clean up a consumed key when metadata verification fails", async () => {
    let cleanupCalls = 0;
    await expect(
      reconcileInitialPairingRecovery("consumed", {
        stageKey: async () => undefined,
        markLocalStaged: async () => undefined,
        commitMetadata: async () => undefined,
        verifyConsumedMetadata: async () => {
          throw new Error("consumed metadata changed");
        },
        cleanupTemporaryKey: async () => {
          cleanupCalls += 1;
        },
      }),
    ).rejects.toThrow("consumed metadata changed");
    expect(cleanupCalls).toBe(0);
  });

  it("allows owner verification and consumed cleanup while settings are legitimately offline", async () => {
    const events: string[] = [];
    const store = memoryStore({
      ownerUserIds: [OWNER_USER_ID],
      onList: () => events.push("owners"),
      onCreate: () => events.push("settings-create"),
      findSettings: () => ({ ...failClosedSettings(OWNER_USER_ID), bridgeStatus: "offline" }),
    });

    await expect(requireActiveLocalPairingOwner(store, TENANT_ID)).resolves.toBe(OWNER_USER_ID);
    assertExactCompletedPairingState(
      { ...failClosedSettings(OWNER_USER_ID), bridgeStatus: "offline" },
      OWNER_USER_ID,
    );
    await reconcileInitialPairingRecovery("consumed", {
      stageKey: async () => {
        events.push("stage");
      },
      markLocalStaged: async () => {
        events.push("mark-staged");
      },
      commitMetadata: async () => {
        events.push("commit-metadata");
      },
      verifyConsumedMetadata: async () => {
        events.push("verify-consumed");
      },
      cleanupTemporaryKey: async () => {
        events.push("cleanup-key");
      },
    });

    expect(events).toEqual(["owners", "verify-consumed", "cleanup-key"]);
  });

  it("recovers only an exact redacted confirmation within the durable ceremony window", () => {
    const now = new Date("2026-07-19T05:00:00.000Z");
    const deviceId = "00000000-0000-4000-8000-000000000002";
    const publicKeySha256 = "a".repeat(64);
    const rawReceipt = {
      deviceId,
      keyVersion: 1,
      pairedAt: now.toISOString(),
      publicKeySha256,
      status: "active",
    };
    const durable = {
      deviceId,
      keyVersion: 1,
      publicKeySha256,
      enrollmentExpiresAt: new Date("2026-07-19T05:05:00.000Z"),
      now,
    };

    expect(parseRecoverablePairingConfirmation({ rawReceipt, ...durable })).toMatchObject({
      deviceId,
      keyVersion: 1,
      publicKeySha256,
      status: "active",
    });
    expect(
      parseRecoverablePairingConfirmation({
        rawReceipt: { ...rawReceipt, unexpected: true },
        ...durable,
      }),
    ).toBeUndefined();
    expect(
      parseRecoverablePairingConfirmation({
        rawReceipt: { ...rawReceipt, deviceId: "00000000-0000-4000-8000-000000000003" },
        ...durable,
      }),
    ).toBeUndefined();
    expect(
      parseRecoverablePairingConfirmation({
        rawReceipt: { ...rawReceipt, pairedAt: "2026-07-19T05:03:00.001Z" },
        ...durable,
      }),
    ).toBeUndefined();
    expect(
      parseRecoverablePairingConfirmation({
        rawReceipt: { ...rawReceipt, pairedAt: "2026-07-19T04:47:59.999Z" },
        ...durable,
      }),
    ).toBeUndefined();
    expect(
      parseRecoverablePairingConfirmation({
        rawReceipt: { ...rawReceipt, pairedAt: "2026-07-19T05:05:00.001Z" },
        ...durable,
        now: new Date("2026-07-19T05:10:00.000Z"),
      }),
    ).toBeUndefined();
  });
});

function memoryStore(input: {
  ownerUserIds: readonly string[];
  deviceIds?: readonly string[];
  onList?: () => void;
  onListDevices?: () => void;
  onCreate?: (tenantId: string, ownerUserId: string) => void;
  findSettings?: () => LocalPairingSettingsSnapshot | undefined;
}): LocalPairingPreflightStore {
  return {
    listActiveOwnerUserIds: async () => {
      input.onList?.();
      return input.ownerUserIds;
    },
    listLocalBridgeDeviceIds: async () => {
      input.onListDevices?.();
      return input.deviceIds ?? [];
    },
    createFailClosedSettings: async (tenantId, ownerUserId) => {
      input.onCreate?.(tenantId, ownerUserId);
    },
    findSettings: async () => input.findSettings?.(),
  };
}

function failClosedSettings(ownerUserId: string): LocalPairingSettingsSnapshot {
  return {
    extensionEnabled: false,
    intakePaused: true,
    maintenanceReadOnly: true,
    providerSpendPaused: true,
    bridgeEnabled: false,
    bridgeStatus: "disabled",
    identityRegistrationMode: "invite_only",
    stationStatus: "offline",
    protocolVersion: "1.0.0",
    updatedByUserId: ownerUserId,
  };
}
