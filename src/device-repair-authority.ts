import { randomUUID } from "node:crypto";

import {
  DeviceKeyCeremonyAuthorizationReceiptSchema,
  DeviceRepairAuthorityRequestSchema,
  canonicalizeJson,
  sha256Hex,
  type DeviceRepairAuthorityRequest,
  type DeviceKeyCeremonyAuthorizationReceipt,
} from "@agng/cloud-contracts";

/**
 * Creates the exact bounded, non-secret request used to stage lost-key repair authority. The
 * confirmation digest binds the complete local intent while the missing prior private key is
 * deliberately neither read nor impersonated.
 */
export function createDeviceRepairAuthorityRequest(
  input: {
    deviceId: string;
    deviceRowVersion: number;
    keyVersion: number;
    lifetimeSeconds?: number;
  },
  createUuid: () => string = randomUUID,
): DeviceRepairAuthorityRequest {
  const commandId = createUuid();
  const ceremonyId = createUuid();
  if (commandId === ceremonyId) {
    throw new Error("Device-repair command and ceremony identities must be distinct.");
  }
  const reasonCode = "owner_recovery" as const;
  const lifetimeSeconds = input.lifetimeSeconds ?? 300;
  const idempotencyKey = `device-repair-authority:${commandId}`;
  const confirmationIntent = {
    confirmationVersion: "agng-local-owner-device-repair-confirmation-v1",
    authorityVersion: "agng-device-repair-authority-v1",
    commandId,
    ceremonyId,
    deviceId: input.deviceId,
    expectedDeviceRowVersion: input.deviceRowVersion,
    expectedKeyVersion: input.keyVersion,
    idempotencyKey,
    reasonCode,
    lifetimeSeconds,
  } as const;
  return DeviceRepairAuthorityRequestSchema.parse({
    authorityVersion: "agng-device-repair-authority-v1",
    commandId,
    ceremonyId,
    deviceId: input.deviceId,
    expectedDeviceRowVersion: input.deviceRowVersion,
    expectedKeyVersion: input.keyVersion,
    ownerConfirmationSha256: sha256Hex(canonicalizeJson(confirmationIntent)),
    idempotencyKey,
    reasonCode,
    lifetimeSeconds,
  });
}

export function assertDeviceRepairAuthorizationMatchesRequest(
  authorizationInput: DeviceKeyCeremonyAuthorizationReceipt,
  requestInput: DeviceRepairAuthorityRequest,
): void {
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(authorizationInput);
  const request = DeviceRepairAuthorityRequestSchema.parse(requestInput);
  if (
    authorization.ceremonyKind !== "re_pair" ||
    authorization.commandId !== request.commandId ||
    authorization.ceremonyId !== request.ceremonyId ||
    authorization.deviceId !== request.deviceId ||
    authorization.expectedDeviceRowVersion !== request.expectedDeviceRowVersion + 1 ||
    authorization.currentKeyVersion !== request.expectedKeyVersion ||
    authorization.ownerConfirmationSha256 !== request.ownerConfirmationSha256 ||
    authorization.reasonCode !== request.reasonCode
  ) {
    throw new Error(
      "The cloud re-pair receipt conflicts with its exact local repair-authority request.",
    );
  }
}

export function assertDeviceKeyAuthorizationMatchesLocalMetadata(
  authorizationInput: DeviceKeyCeremonyAuthorizationReceipt,
  device: {
    deviceId: string;
    rowVersion: number;
    keyVersion: number;
    publicKeyFingerprint: string;
  },
): void {
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(authorizationInput);
  const expectedAuthorizationRowVersion =
    device.rowVersion + (authorization.ceremonyKind === "re_pair" ? 1 : 0);
  if (
    device.deviceId !== authorization.deviceId ||
    expectedAuthorizationRowVersion !== authorization.expectedDeviceRowVersion ||
    device.keyVersion !== authorization.currentKeyVersion ||
    device.publicKeyFingerprint !== authorization.priorPublicKeySha256
  ) {
    throw new Error("The cloud authorization receipt conflicts with local device metadata.");
  }
}
