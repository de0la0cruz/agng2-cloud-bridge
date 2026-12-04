import { createPublicKey, randomBytes, randomUUID, sign } from "node:crypto";

import {
  CLOUD_PROTOCOL_VERSION,
  DeviceKeyCeremonyAuthorizationReceiptSchema,
  DeviceKeyCeremonyChallengeSchema,
  DeviceKeyCeremonyConfirmationSchema,
  DeviceKeyCeremonyEnrollmentSchema,
  DeviceKeyCeremonyProofSchema,
  canonicalDeviceKeyCeremonyProofPayload,
  canonicalPriorKeyAuthorizationPayload,
  sha256Hex,
  type DeviceKeyCeremonyChallenge,
  type DeviceKeyCeremonyConfirmation,
  type DeviceKeyCeremonyEnrollment,
  type DeviceKeyCeremonyProof,
  type DeviceKeyCeremonyAuthorizationReceipt,
} from "@agng/cloud-contracts";

import {
  generateAndStoreBridgeKey,
  isKeychainItemNotFoundError,
  publicKeyIdentity,
  readBridgePrivateKey,
  removeBridgePrivateKey,
  storeBridgePrivateKey,
  type KeychainOptions,
} from "./keychain.js";

export interface LocalDeviceKeyCeremony {
  enrollment: DeviceKeyCeremonyEnrollment;
  oneTimeCodeSha256: string;
  temporaryKeychainAccount: string;
  rollbackKeychainAccount: string;
}

const temporaryAccount = (ceremonyId: string): string => `key-ceremony:${ceremonyId}`;
const backupAccount = (ceremonyId: string): string => `key-backup:${ceremonyId}`;

/**
 * Generates the next key under a temporary Keychain account. It never changes the live key.
 * Rotation is additionally signed by the current key; re-pair deliberately cannot claim that.
 */
export async function beginLocalDeviceKeyCeremony(input: {
  service: string;
  authorizationReceipt: DeviceKeyCeremonyAuthorizationReceipt;
  buildIdentity: string;
  localDisplayIdentity: string;
  now?: Date;
  keychain?: KeychainOptions;
}): Promise<LocalDeviceKeyCeremony> {
  const now = input.now ?? new Date();
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
    input.authorizationReceipt,
  );
  if (!Number.isFinite(now.getTime())) throw new Error("Device-key ceremony time is invalid.");
  if (Date.parse(authorization.expiresAt) <= now.getTime()) {
    throw new Error("The device-key ceremony authorization has expired.");
  }
  const ceremonyId = authorization.ceremonyId;
  const operationId = randomUUID();
  const temporaryKeychainAccount = temporaryAccount(ceremonyId);
  const identity = await generateAndStoreBridgeKey(
    { deviceId: temporaryKeychainAccount, service: input.service },
    input.keychain,
  );
  const oneTimeCode = randomBytes(32).toString("base64url");
  const unsigned = {
    ceremonyVersion: "agng-device-key-ceremony-v1" as const,
    protocolVersion: CLOUD_PROTOCOL_VERSION,
    ceremonyId,
    operationId,
    authorizationId: authorization.authorizationId,
    authorizationReceiptSha256: authorization.receiptSha256,
    ceremonyKind: authorization.ceremonyKind,
    deviceId: authorization.deviceId,
    currentKeyVersion: authorization.currentKeyVersion,
    nextKeyVersion: authorization.nextKeyVersion,
    expiresAt: authorization.expiresAt,
    localDisplayIdentity: input.localDisplayIdentity,
    newPublicKeyAlgorithm: "Ed25519" as const,
    newPublicKey: identity.publicKey,
    newPublicKeySha256: identity.publicKeyFingerprint,
    priorPublicKeySha256: authorization.priorPublicKeySha256,
    buildIdentity: input.buildIdentity,
    ownerCommandSha256: authorization.commandSha256,
    ownerConfirmationSha256: authorization.ownerConfirmationSha256,
    reasonCode: authorization.reasonCode,
  };
  let priorKeyAuthorizationSignature: string | undefined;
  try {
    if (authorization.ceremonyKind === "rotate") {
      const currentKey = await readBridgePrivateKey(
        { deviceId: authorization.deviceId, service: input.service },
        input.keychain,
      );
      const currentIdentity = publicKeyIdentity(createPublicKey(currentKey));
      if (currentIdentity.publicKeyFingerprint !== authorization.priorPublicKeySha256) {
        throw new Error("The current Keychain key does not match the owner-confirmed device.");
      }
      priorKeyAuthorizationSignature = sign(
        null,
        canonicalPriorKeyAuthorizationPayload(unsigned),
        currentKey,
      ).toString("base64url");
    }
    const enrollment = DeviceKeyCeremonyEnrollmentSchema.parse({
      ...unsigned,
      oneTimeCode,
      ...(priorKeyAuthorizationSignature ? { priorKeyAuthorizationSignature } : {}),
    });
    return {
      enrollment,
      oneTimeCodeSha256: sha256Hex(oneTimeCode),
      temporaryKeychainAccount,
      rollbackKeychainAccount: backupAccount(ceremonyId),
    };
  } catch (error) {
    try {
      await removeIfPresent(temporaryKeychainAccount, input.service, input.keychain);
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        "The device-key ceremony failed and temporary Keychain cleanup is required.",
      );
    }
    throw error;
  }
}

export async function proveDeviceKeyCeremonyChallenge(input: {
  enrollment: DeviceKeyCeremonyEnrollment;
  challenge: DeviceKeyCeremonyChallenge;
  service: string;
  now?: Date;
  keychain?: KeychainOptions;
}): Promise<DeviceKeyCeremonyProof> {
  const enrollment = DeviceKeyCeremonyEnrollmentSchema.parse(input.enrollment);
  const challenge = DeviceKeyCeremonyChallengeSchema.parse(input.challenge);
  const now = input.now ?? new Date();
  for (const field of [
    "protocolVersion",
    "ceremonyId",
    "operationId",
    "authorizationId",
    "authorizationReceiptSha256",
    "ceremonyKind",
    "deviceId",
    "currentKeyVersion",
    "nextKeyVersion",
    "newPublicKeySha256",
    "ownerConfirmationSha256",
  ] as const) {
    if (challenge[field] !== enrollment[field]) {
      throw new Error(`The device-key challenge ${field} does not match the enrollment.`);
    }
  }
  if (sha256Hex(Buffer.from(challenge.challenge, "base64url")) !== challenge.challengeSha256) {
    throw new Error("The device-key challenge checksum is invalid.");
  }
  if (Date.parse(challenge.expiresAt) <= now.getTime()) {
    throw new Error("The device-key challenge has expired.");
  }
  const newKey = await readBridgePrivateKey(
    { deviceId: temporaryAccount(enrollment.ceremonyId), service: input.service },
    input.keychain,
  );
  const identity = publicKeyIdentity(createPublicKey(newKey));
  if (identity.publicKeyFingerprint !== enrollment.newPublicKeySha256) {
    throw new Error("The staged Keychain key no longer matches this ceremony.");
  }
  const signingFields = {
    ceremonyVersion: enrollment.ceremonyVersion,
    protocolVersion: enrollment.protocolVersion,
    ceremonyId: enrollment.ceremonyId,
    operationId: enrollment.operationId,
    challengeId: challenge.challengeId,
    authorizationId: enrollment.authorizationId,
    authorizationReceiptSha256: enrollment.authorizationReceiptSha256,
    ceremonyKind: enrollment.ceremonyKind,
    deviceId: enrollment.deviceId,
    currentKeyVersion: enrollment.currentKeyVersion,
    nextKeyVersion: enrollment.nextKeyVersion,
    newPublicKey: enrollment.newPublicKey,
    newPublicKeySha256: enrollment.newPublicKeySha256,
    ownerConfirmationSha256: enrollment.ownerConfirmationSha256,
    proofTimestamp: now.toISOString(),
  } as const;
  return DeviceKeyCeremonyProofSchema.parse({
    ...signingFields,
    oneTimeCode: enrollment.oneTimeCode,
    signature: sign(
      null,
      canonicalDeviceKeyCeremonyProofPayload({ challenge, proof: signingFields }),
      newKey,
    ).toString("base64url"),
  });
}

export function validateDeviceKeyCeremonyConfirmation(input: {
  confirmation: unknown;
  enrollment: DeviceKeyCeremonyEnrollment;
  authorizationReceipt: DeviceKeyCeremonyAuthorizationReceipt;
  now?: Date;
}): DeviceKeyCeremonyConfirmation {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const enrollment = DeviceKeyCeremonyEnrollmentSchema.parse(input.enrollment);
  const authorization = DeviceKeyCeremonyAuthorizationReceiptSchema.parse(
    input.authorizationReceipt,
  );
  const now = input.now ?? new Date();
  if (
    confirmation.ceremonyId !== enrollment.ceremonyId ||
    confirmation.operationId !== enrollment.operationId ||
    confirmation.authorizationId !== enrollment.authorizationId ||
    confirmation.authorizationReceiptSha256 !== enrollment.authorizationReceiptSha256 ||
    confirmation.ceremonyKind !== enrollment.ceremonyKind ||
    confirmation.deviceId !== enrollment.deviceId ||
    confirmation.priorKeyVersion !== enrollment.currentKeyVersion ||
    confirmation.activeKeyVersion !== enrollment.nextKeyVersion ||
    confirmation.priorPublicKeySha256 !== enrollment.priorPublicKeySha256 ||
    confirmation.activePublicKeySha256 !== enrollment.newPublicKeySha256 ||
    confirmation.ownerConfirmationSha256 !== enrollment.ownerConfirmationSha256 ||
    authorization.authorizationId !== enrollment.authorizationId ||
    authorization.receiptSha256 !== enrollment.authorizationReceiptSha256 ||
    authorization.ceremonyId !== enrollment.ceremonyId ||
    authorization.commandSha256 !== enrollment.ownerCommandSha256 ||
    authorization.ownerConfirmationSha256 !== enrollment.ownerConfirmationSha256 ||
    confirmation.expectedDeviceRowVersion !== authorization.expectedDeviceRowVersion ||
    confirmation.deviceRowVersion !==
      authorization.expectedDeviceRowVersion + (confirmation.ceremonyKind === "rotate" ? 2 : 1) ||
    Date.parse(confirmation.activatedAt) > now.getTime() + 120_000 ||
    Date.parse(confirmation.activatedAt) < Date.parse(enrollment.expiresAt) - 1_020_000
  ) {
    throw new Error("The cloud device-key confirmation does not match this local ceremony.");
  }
  return confirmation;
}

/**
 * Stages the confirmed new key as live while preserving the prior key in Keychain. The backup is
 * retained until the caller has atomically persisted the matching local device row.
 */
export async function stageLocalDeviceKeyActivation(input: {
  confirmation: DeviceKeyCeremonyConfirmation;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const temporary = temporaryAccount(confirmation.ceremonyId);
  const backup = backupAccount(confirmation.ceremonyId);
  const staged = await readBridgePrivateKey(
    { deviceId: temporary, service: input.service },
    input.keychain,
  );
  const stagedIdentity = publicKeyIdentity(createPublicKey(staged));
  if (stagedIdentity.publicKeyFingerprint !== confirmation.activePublicKeySha256) {
    throw new Error("The confirmed cloud key does not match the staged Keychain key.");
  }
  const current = await readIfPresent(confirmation.deviceId, input.service, input.keychain);
  if (current) {
    const currentFingerprint = publicKeyIdentity(createPublicKey(current)).publicKeyFingerprint;
    if (currentFingerprint === confirmation.priorPublicKeySha256) {
      const existingBackup = await readIfPresent(backup, input.service, input.keychain);
      if (!existingBackup) {
        await storeBridgePrivateKey(
          { deviceId: backup, service: input.service },
          current,
          input.keychain,
        );
      }
    } else if (currentFingerprint !== confirmation.activePublicKeySha256) {
      throw new Error("The live Keychain key changed outside this ceremony.");
    }
  } else if (confirmation.ceremonyKind === "rotate") {
    throw new Error("Rotation cannot replace a missing current Keychain key.");
  }
  await storeBridgePrivateKey(
    { deviceId: confirmation.deviceId, service: input.service },
    staged,
    input.keychain,
  );
  const activated = await readBridgePrivateKey(
    { deviceId: confirmation.deviceId, service: input.service },
    input.keychain,
  );
  if (
    publicKeyIdentity(createPublicKey(activated)).publicKeyFingerprint !==
    confirmation.activePublicKeySha256
  ) {
    throw new Error("The activated Keychain key failed verification.");
  }
}

/** Finalizes only after the matching local database transaction has committed. */
export async function commitLocalDeviceKeyActivation(input: {
  confirmation: DeviceKeyCeremonyConfirmation;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const live = await readBridgePrivateKey(
    { deviceId: confirmation.deviceId, service: input.service },
    input.keychain,
  );
  if (
    publicKeyIdentity(createPublicKey(live)).publicKeyFingerprint !==
    confirmation.activePublicKeySha256
  ) {
    throw new Error("The live Keychain key does not match the confirmed active version.");
  }
  const cleanupErrors: unknown[] = [];
  for (const account of [
    temporaryAccount(confirmation.ceremonyId),
    backupAccount(confirmation.ceremonyId),
  ]) {
    try {
      await removeIfPresent(account, input.service, input.keychain);
    } catch (error) {
      cleanupErrors.push(error);
    }
  }
  if (cleanupErrors.length > 0) {
    throw new AggregateError(
      cleanupErrors,
      "The device-key activation committed, but Keychain cleanup is required.",
    );
  }
  await assertRecoveryItemsAbsent(confirmation.ceremonyId, input.service, input.keychain);
}

/**
 * Recovers after local metadata persistence fails *after* cloud activation. At this point the old
 * key has already been revoked by the cloud, so restoring it would strand the station and deleting
 * the staged key would destroy the only usable credential. Keep the confirmed key live and retain
 * both temporary/backup items until metadata persistence is retried and commit can clean them up.
 */
export async function recoverCloudActivatedDeviceKey(input: {
  confirmation: DeviceKeyCeremonyConfirmation;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const confirmation = DeviceKeyCeremonyConfirmationSchema.parse(input.confirmation);
  const temporary = temporaryAccount(confirmation.ceremonyId);
  const staged = await readBridgePrivateKey(
    { deviceId: temporary, service: input.service },
    input.keychain,
  );
  if (
    publicKeyIdentity(createPublicKey(staged)).publicKeyFingerprint !==
    confirmation.activePublicKeySha256
  ) {
    throw new Error("The recoverable staged key does not match the cloud-active key.");
  }
  await storeBridgePrivateKey(
    { deviceId: confirmation.deviceId, service: input.service },
    staged,
    input.keychain,
  );
  const live = await readBridgePrivateKey(
    { deviceId: confirmation.deviceId, service: input.service },
    input.keychain,
  );
  if (
    publicKeyIdentity(createPublicKey(live)).publicKeyFingerprint !==
    confirmation.activePublicKeySha256
  ) {
    throw new Error("The cloud-active key could not be recovered locally.");
  }
}

/** @deprecated Use recoverCloudActivatedDeviceKey; cloud-confirmed activation cannot roll back. */
export async function rollbackLocalDeviceKeyActivation(
  input: Parameters<typeof recoverCloudActivatedDeviceKey>[0],
): Promise<void> {
  await recoverCloudActivatedDeviceKey(input);
}

/** Cancels only a ceremony that has not received a cloud activation confirmation. */
export async function cancelUnconfirmedDeviceKeyCeremony(input: {
  ceremonyId: string;
  service: string;
  keychain?: KeychainOptions;
}): Promise<void> {
  const cleanupErrors: unknown[] = [];
  for (const account of [temporaryAccount(input.ceremonyId), backupAccount(input.ceremonyId)]) {
    try {
      await removeIfPresent(account, input.service, input.keychain);
    } catch (error) {
      cleanupErrors.push(error);
    }
  }
  if (cleanupErrors.length > 0) {
    throw new AggregateError(
      cleanupErrors,
      "The unconfirmed device-key ceremony recovery items could not be removed.",
    );
  }
  await assertRecoveryItemsAbsent(input.ceremonyId, input.service, input.keychain);
}

async function assertRecoveryItemsAbsent(
  ceremonyId: string,
  service: string,
  keychain?: KeychainOptions,
): Promise<void> {
  for (const account of [temporaryAccount(ceremonyId), backupAccount(ceremonyId)]) {
    if ((await readIfPresent(account, service, keychain)) !== undefined) {
      throw new Error("A device-key ceremony recovery item remained in macOS Keychain.");
    }
  }
}

async function readIfPresent(account: string, service: string, keychain?: KeychainOptions) {
  try {
    return await readBridgePrivateKey({ deviceId: account, service }, keychain);
  } catch (error) {
    if (isKeychainItemNotFoundError(error)) return undefined;
    throw error;
  }
}

async function removeIfPresent(
  account: string,
  service: string,
  keychain?: KeychainOptions,
): Promise<void> {
  try {
    await removeBridgePrivateKey({ deviceId: account, service }, keychain);
  } catch (error) {
    if (!isKeychainItemNotFoundError(error)) throw error;
    // Removing an absent temporary item is idempotent. Subsequent key verification is authoritative.
  }
}
