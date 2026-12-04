import {
  canonicalizeJson,
  sha256Hex,
  withDeviceKeyCeremonyAuthorizationChecksum,
} from "@agng/cloud-contracts";
import { describe, expect, it } from "vitest";

import {
  assertDeviceKeyAuthorizationMatchesLocalMetadata,
  assertDeviceRepairAuthorizationMatchesRequest,
  createDeviceRepairAuthorityRequest,
} from "../src/device-repair-authority.js";

const commandId = "123e4567-e89b-42d3-a456-426614174001";
const ceremonyId = "123e4567-e89b-42d3-a456-426614174002";
const deviceId = "123e4567-e89b-42d3-a456-426614174003";

describe("local lost-key repair authority request", () => {
  it("creates one exact bounded request with a canonical owner-confirmation digest", () => {
    const ids = [commandId, ceremonyId];
    const request = createDeviceRepairAuthorityRequest(
      { deviceId, deviceRowVersion: 7, keyVersion: 3 },
      () => ids.shift()!,
    );
    const idempotencyKey = `device-repair-authority:${commandId}`;
    expect(request).toEqual({
      authorityVersion: "agng-device-repair-authority-v1",
      commandId,
      ceremonyId,
      deviceId,
      expectedDeviceRowVersion: 7,
      expectedKeyVersion: 3,
      ownerConfirmationSha256: sha256Hex(
        canonicalizeJson({
          confirmationVersion: "agng-local-owner-device-repair-confirmation-v1",
          authorityVersion: "agng-device-repair-authority-v1",
          commandId,
          ceremonyId,
          deviceId,
          expectedDeviceRowVersion: 7,
          expectedKeyVersion: 3,
          idempotencyKey,
          reasonCode: "owner_recovery",
          lifetimeSeconds: 300,
        }),
      ),
      idempotencyKey,
      reasonCode: "owner_recovery",
      lifetimeSeconds: 300,
    });
    expect(JSON.stringify(request)).not.toMatch(/private|signature|oneTimeCode/iu);
  });

  it("rejects a non-persisted row and non-distinct operation identities", () => {
    const ids = [commandId, ceremonyId];
    expect(() =>
      createDeviceRepairAuthorityRequest(
        { deviceId, deviceRowVersion: 0, keyVersion: 3 },
        () => ids.shift()!,
      ),
    ).toThrow(/persisted device row version/u);
    expect(() =>
      createDeviceRepairAuthorityRequest(
        { deviceId, deviceRowVersion: 7, keyVersion: 3 },
        () => commandId,
      ),
    ).toThrow(/must be distinct/u);
  });

  it("accepts only the post-revocation re-pair row and exact local prior metadata", () => {
    const ids = [commandId, ceremonyId];
    const request = createDeviceRepairAuthorityRequest(
      { deviceId, deviceRowVersion: 7, keyVersion: 3 },
      () => ids.shift()!,
    );
    const authorization = authorizationReceipt({
      ceremonyKind: "re_pair",
      expectedDeviceRowVersion: 8,
      currentKeyVersion: 3,
      ownerConfirmationSha256: request.ownerConfirmationSha256,
    });
    expect(() =>
      assertDeviceRepairAuthorizationMatchesRequest(authorization, request),
    ).not.toThrow();
    const device = {
      deviceId,
      rowVersion: 7,
      keyVersion: 3,
      publicKeyFingerprint: "3".repeat(64),
    };
    expect(() =>
      assertDeviceKeyAuthorizationMatchesLocalMetadata(authorization, device),
    ).not.toThrow();
    for (const rowVersion of [6, 8]) {
      expect(() =>
        assertDeviceKeyAuthorizationMatchesLocalMetadata(authorization, {
          ...device,
          rowVersion,
        }),
      ).toThrow(/local device metadata/u);
    }
    expect(() =>
      assertDeviceRepairAuthorizationMatchesRequest(
        { ...authorization, ceremonyId: "123e4567-e89b-42d3-a456-426614174004" },
        request,
      ),
    ).toThrow();
  });

  it("keeps rotation on the unchanged local prior row", () => {
    const authorization = authorizationReceipt({
      ceremonyKind: "rotate",
      expectedDeviceRowVersion: 7,
      currentKeyVersion: 3,
      ownerConfirmationSha256: "4".repeat(64),
    });
    const device = {
      deviceId,
      rowVersion: 7,
      keyVersion: 3,
      publicKeyFingerprint: "3".repeat(64),
    };
    expect(() =>
      assertDeviceKeyAuthorizationMatchesLocalMetadata(authorization, device),
    ).not.toThrow();
    expect(() =>
      assertDeviceKeyAuthorizationMatchesLocalMetadata(authorization, {
        ...device,
        rowVersion: 8,
      }),
    ).toThrow(/local device metadata/u);
  });
});

function authorizationReceipt(input: {
  ceremonyKind: "rotate" | "re_pair";
  expectedDeviceRowVersion: number;
  currentKeyVersion: number;
  ownerConfirmationSha256: string;
}) {
  return withDeviceKeyCeremonyAuthorizationChecksum({
    receiptVersion: "agng-device-key-ceremony-authorization-v1",
    authorizationId: "123e4567-e89b-42d3-a456-426614174005",
    ceremonyId,
    commandId,
    commandSha256: "1".repeat(64),
    ownerConfirmationSha256: input.ownerConfirmationSha256,
    ceremonyKind: input.ceremonyKind,
    deviceId,
    expectedDeviceRowVersion: input.expectedDeviceRowVersion,
    currentKeyVersion: input.currentKeyVersion,
    nextKeyVersion: input.currentKeyVersion + 1,
    priorPublicKeySha256: "3".repeat(64),
    reasonCode: "owner_recovery",
    issuedAt: "2026-07-16T21:00:00.000Z",
    expiresAt: "2026-07-16T21:05:00.000Z",
    authorizationRowVersion: 1,
  });
}
